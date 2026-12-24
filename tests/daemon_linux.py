import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def wait_for(predicate, timeout=6.0, description="condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError(f"Timed out waiting for {description}")


def make_zone_copy(fixtures: Path, dst: Path):
    fixture = fixtures / "ex2"
    identities = list(fixture.glob("*.zaf"))
    reference = fixture / "plaintext"
    control = fixture / ".zcctl"
    dst.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(control, dst / ".zcctl")
    shutil.copyfile(identities[0], dst / identities[0].name)
    expected = {}
    for file in reference.glob("*.txt"):
        shutil.copyfile(fixture / file.name, dst / file.name)
        expected[file.name] = file.read_bytes()
    return expected


def main():
    binary, fixtures = (Path(arg).resolve() for arg in sys.argv[1:])
    fixture = fixtures / "ex2"
    password_file = fixtures / "mock_password.txt"
    if not (fixture.is_dir() and password_file.is_file() and (fixture / ".zcctl").is_file()):
        print("Skipped: disposable zone fixture missing")
        return 77
    if shutil.which("fusermount3") is None:
        print("Skipped: fusermount3 unavailable")
        return 77
    try:
        os.close(os.open("/dev/fuse", os.O_RDWR | os.O_CLOEXEC))
    except OSError as error:
        print(f"Skipped: /dev/fuse unavailable: {error.strerror}")
        return 77

    password = password_file.read_bytes().removesuffix(b"\r\n").removesuffix(b"\n")

    with tempfile.TemporaryDirectory(prefix="dezed-daemon-linux-") as tmp:
        root = Path(tmp)
        home = root / "home"
        runtime = root / "run"
        home.mkdir()
        runtime.mkdir(mode=0o700)
        mounts_dir = home / "ZoneCentral Mounts"

        zone1 = root / "zone1"
        zone2 = root / "zone2"
        expected = make_zone_copy(fixtures, zone1)
        make_zone_copy(fixtures, zone2)

        fifo = root / "events.fifo"
        os.mkfifo(fifo)

        prompt_log = root / "prompts.log"
        prompt_script = root / "prompt.sh"
        prompt_script.write_text(
            "#!/bin/sh\n"
            f"echo called >> '{prompt_log}'\n"
            "if [ -f '" + str(root / "cancel_prompt") + "' ]; then exit 1; fi\n"
            "if [ -f '" + str(root / "slow_prompt") + "' ]; then sleep 10; exit 1; fi\n"
            f"printf '%s\\n' '{password.decode()}'\n"
        )
        prompt_script.chmod(0o700)

        env = dict(os.environ)
        env["HOME"] = str(home)
        env["XDG_RUNTIME_DIR"] = str(runtime)
        env["DEZED_TEST_EVENT_FIFO"] = str(fifo)
        env["DEZED_PROMPT_HELPER"] = str(prompt_script)

        daemon = subprocess.Popen([str(binary), "--run-daemon"], env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        event_fd = None
        try:
            event_fd = open(fifo, "w", buffering=1)

            def send_event(kind, vol_id, gen, path, label, usb=1, rw=0):
                event_fd.write(f"{kind}\t{vol_id}\t{gen}\t{path}\t{label}\t{usb}\t{rw}\n")
                event_fd.flush()

            # 1. Cancel prompt suppresses retry for same attachment.
            (root / "cancel_prompt").touch()
            send_event("arrived", "vol-a", 1, zone1, "SameLabel")
            wait_for(lambda: prompt_log.exists() and prompt_log.read_text().count("called") == 1,
                     description="first cancelled prompt")
            send_event("arrived", "vol-a", 1, zone1, "SameLabel")
            time.sleep(0.3)
            assert prompt_log.read_text().count("called") == 1, "cancelled attachment retried"

            # 2. Replug (gen 2) prompts, unlocks, mounts, and caches password.
            (root / "cancel_prompt").unlink()
            send_event("arrived", "vol-a", 2, zone1, "SameLabel")
            target1 = mounts_dir / "SameLabel (Read-Only)"
            wait_for(lambda: target1.is_mount(), description="first daemon mount")
            for name, data in expected.items():
                assert (target1 / name).read_bytes() == data, f"mismatch for {name}"

            # 3. Second identically labeled drive reuses cached password with zero extra prompts!
            prompts_before = prompt_log.read_text().count("called")
            send_event("arrived", "vol-b", 1, zone2, "SameLabel")
            target2 = mounts_dir / "SameLabel (Read-Only) (2)"
            wait_for(lambda: target2.is_mount(), description="second collision-safe daemon mount")
            for name, data in expected.items():
                assert (target2 / name).read_bytes() == data, f"mismatch for {name} on mount 2"
            assert prompt_log.read_text().count("called") == prompts_before, "cache hit prompted again"

            # 4. Surprise removal during active slow prompt aborts prompt without mounting vol-c or affecting vol-b.
            (root / "slow_prompt").touch()
            zone3 = root / "zone3"
            make_zone_copy(fixtures, zone3)
            # Clear session cache first so vol-c triggers the slow prompt instead of hitting cache.
            subprocess.run([str(binary), "--lock"], env=env, capture_output=True, timeout=5)
            prompts_before_slow = prompt_log.read_text().count("called")
            send_event("arrived", "vol-c", 1, zone3, "SlowLabel")
            wait_for(lambda: prompt_log.read_text().count("called") > prompts_before_slow,
                     description="vol-c slow prompt start")
            send_event("removed", "vol-c", 1, zone3, "SlowLabel")
            target3 = mounts_dir / "SlowLabel (Read-Only)"
            time.sleep(0.3)
            assert not target3.is_mount() and not target3.exists(), "removed vol-c mounted after cancel"
            (root / "slow_prompt").unlink()

            # Removal of vol-a unmounts and removes its owned empty directory without affecting vol-b.
            send_event("removed", "vol-a", 2, zone1, "SameLabel")
            wait_for(lambda: not target1.is_mount(), description="vol-a unmount")
            wait_for(lambda: not target1.exists(), description="vol-a empty mount dir cleanup")
            assert target2.is_mount(), "vol-b was affected by vol-a removal"

            # 5. CLI still works alongside running daemon.
            out_dir = root / "cli-out"
            cli_res = subprocess.run([str(binary), "--source", str(zone1), "--zaf",
                                      str(next(zone1.glob("*.zaf"))), "-p", password.decode(),
                                      "--output", str(out_dir)],
                                     env=env, capture_output=True, timeout=10)
            assert cli_res.returncode == 0, cli_res.stderr

            # 6. Daemon shutdown unmounts remaining drive and cleans empty directory.
            daemon.send_signal(signal.SIGTERM)
            assert daemon.wait(timeout=8) == 0, daemon.stderr.read()
            wait_for(lambda: not target2.is_mount(), description="vol-b unmount on shutdown")
            wait_for(lambda: not target2.exists(), description="vol-b dir cleanup on shutdown")

            # Clean session agent spawned by daemon.
            subprocess.run([str(binary), "--lock"], env=env, capture_output=True, timeout=5)
        finally:
            if event_fd is not None:
                event_fd.close()
            if daemon.poll() is None:
                daemon.kill()
                daemon.wait(timeout=5)
            for p in list(mounts_dir.glob("*")) if mounts_dir.exists() else []:
                if p.is_mount():
                    subprocess.run(["fusermount3", "-uz", str(p)], check=False)
            subprocess.run([str(binary), "--lock"], env=env, capture_output=True, timeout=5)

    print("daemon_linux: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
