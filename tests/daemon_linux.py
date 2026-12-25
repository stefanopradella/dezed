import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from session import packet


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

        def cli(option):
            return subprocess.run([str(binary), option], env=env, capture_output=True, timeout=8)

        assert cli("--lock").returncode == 0, "lock failed without a running daemon or agent"
        assert cli("--remount").returncode != 0, "remount reported success without a running daemon"

        control_socket = runtime / "dezed" / "daemon.sock"
        cache_socket = runtime / "dezed" / "agent.sock"
        control_socket.parent.mkdir(mode=0o700)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as stale:
            stale.bind(str(control_socket))
            control_socket.chmod(0o600)
        assert cli("--lock").returncode == 0, "a stale daemon socket blocked cache locking"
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
            target1 = mounts_dir / "dezed SameLabel (Read-Only)"
            wait_for(lambda: target1.is_mount(), description="first daemon mount")
            for name, data in expected.items():
                assert (target1 / name).read_bytes() == data, f"mismatch for {name}"

            # 3. Second identically labeled drive reuses cached password with zero extra prompts!
            prompts_before = prompt_log.read_text().count("called")
            send_event("arrived", "vol-b", 1, zone2, "SameLabel")
            target2 = mounts_dir / "dezed SameLabel (Read-Only) (2)"
            wait_for(lambda: target2.is_mount(), description="second collision-safe daemon mount")
            for name, data in expected.items():
                assert (target2 / name).read_bytes() == data, f"mismatch for {name} on mount 2"
            assert prompt_log.read_text().count("called") == prompts_before, "cache hit prompted again"
            assert stat.S_IMODE(control_socket.stat().st_mode) == 0o600, "daemon socket permissions are too broad"
            assert cli("--run-daemon").returncode != 0, "a second daemon took over the active daemon socket"
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as malformed:
                malformed.settimeout(3)
                malformed.connect(str(control_socket))
                malformed.sendall(b"LL")
                assert malformed.recv(1) == b"", "daemon accepted an oversized lock command"
            assert target1.is_mount() and target2.is_mount(), "a malformed command unmounted a drive"

            # 4. Surprise removal during active slow prompt aborts prompt without mounting vol-c or affecting vol-b.
            (root / "slow_prompt").touch()
            zone3 = root / "zone3"
            make_zone_copy(fixtures, zone3)
            # Clear session cache first so vol-c triggers the slow prompt instead of hitting cache.
            assert packet(cache_socket, 5) == (0x81, b"")
            prompts_before_slow = prompt_log.read_text().count("called")
            send_event("arrived", "vol-c", 1, zone3, "SlowLabel")
            wait_for(lambda: prompt_log.read_text().count("called") > prompts_before_slow,
                     description="vol-c slow prompt start")
            send_event("removed", "vol-c", 1, zone3, "SlowLabel")
            target3 = mounts_dir / "dezed SlowLabel (Read-Only)"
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
                                      str(next(zone1.glob("*.zaf"))), "--password", password.decode(), "--no-cache",
                                      "--output", str(out_dir)],
                                     env=env, capture_output=True, timeout=10)
            assert cli_res.returncode == 0, cli_res.stderr

            # 6. Writable daemon mount lifecycle: edit, boundaries, atomic save-as, short rename,
            #    protected files, unmount, zero plaintext staging files, independent CLI export verification.
            rw_zone = root / "rw-zone"
            rw_expected = make_zone_copy(fixtures, rw_zone)
            zaf_name = next(rw_zone.glob("*.zaf")).name
            send_event("arrived", "vol-rw", 1, rw_zone, "WritableUSB", usb=1, rw=1)
            rw_target = mounts_dir / "dezed WritableUSB"
            wait_for(lambda: rw_target.is_mount(), description="writable daemon mount")

            # Verify existing files readable.
            for name, data in rw_expected.items():
                assert (rw_target / name).read_bytes() == data, f"rw initial read mismatch for {name}"

            # Protected files cannot be modified or deleted.
            for protected in (".zcctl", zaf_name):
                try:
                    (rw_target / protected).unlink()
                except OSError:
                    pass
                else:
                    raise AssertionError(f"protected file {protected} was deleted")

            # Create short file (12B), rename (re-encrypts under new basename), grow 12->17, 17->520->535.
            (rw_target / "tiny.txt").write_bytes(b"short-12byte")
            (rw_target / "tiny.txt").rename(rw_target / "renamed_tiny.txt")
            assert (rw_target / "renamed_tiny.txt").read_bytes() == b"short-12byte"

            boundary_data = b"B" * 535
            (rw_target / "boundary.bin").write_bytes(b"A" * 12)
            assert (rw_target / "boundary.bin").read_bytes() == b"A" * 12
            with open(rw_target / "boundary.bin", "r+b") as f:
                f.write(b"B" * 17)
                f.flush()
            with open(rw_target / "boundary.bin", "r+b") as f:
                f.write(b"B" * 520)
                f.flush()
            with open(rw_target / "boundary.bin", "r+b") as f:
                f.write(boundary_data)
                f.flush()
            assert (rw_target / "boundary.bin").read_bytes() == boundary_data

            # Editor atomic save-as via temp file + rename.
            (rw_target / "note.txt").write_bytes(b"old note content")
            (rw_target / ".note.txt.tmp").write_bytes(b"new atomic note!")
            (rw_target / ".note.txt.tmp").rename(rw_target / "note.txt")
            assert (rw_target / "note.txt").read_bytes() == b"new atomic note!"

            # Subdirectory + unlink + rmdir.
            sub = rw_target / "folder"
            sub.mkdir()
            (sub / "temp.txt").write_bytes(b"remove me")
            (sub / "temp.txt").unlink()
            sub.rmdir()

            # Read-only mount rejects writes with EROFS.
            try:
                (target2 / "ro_forbidden.txt").write_bytes(b"nope")
            except OSError as error:
                assert error.errno == 30, f"expected EROFS(30), got {error}"
            else:
                raise AssertionError("read-only mount accepted write")

            # Lock both daemon mounts and reopen the same attached volumes using fresh prompts.
            locked = cli("--lock")
            assert locked.returncode == 0, locked.stderr
            assert not target2.exists() and not rw_target.exists(), "lock returned before daemon unmounts finished"
            assert not cache_socket.exists(), "lock left the password cache active"
            assert cli("--lock").returncode == 0, "locking again failed"
            prompts_before = prompt_log.read_text().count("called")
            send_event("arrived", "vol-b", 1, zone2, "SameLabel")
            send_event("arrived", "vol-rw", 1, rw_zone, "WritableUSB", usb=1, rw=1)
            time.sleep(0.3)
            assert not list(mounts_dir.iterdir()), "repeated arrivals reopened a locked drive"
            assert prompt_log.read_text().count("called") == prompts_before, "a locked drive prompted before remount"

            remounted = cli("--remount")
            assert remounted.returncode == 0, remounted.stderr
            target2 = mounts_dir / "dezed SameLabel (Read-Only)"
            wait_for(lambda: target2.is_mount() and rw_target.is_mount(), description="both daemon drives remounted")
            assert prompt_log.read_text().count("called") == prompts_before + 2, "remount skipped a fresh prompt"
            assert (rw_target / "note.txt").read_bytes() == b"new atomic note!", "lock lost a completed write"

            # Unmount writable zone cleanly.
            send_event("removed", "vol-rw", 1, rw_zone, "WritableUSB", usb=1, rw=1)
            wait_for(lambda: not rw_target.is_mount(), description="vol-rw unmount")
            wait_for(lambda: not rw_target.exists(), description="vol-rw dir cleanup")

            # Verify zero plaintext staging files and backing ciphertext != plaintext.
            assert not list(rw_zone.glob(".dezed-*")), "leftover staging files in backing zone"
            assert (rw_zone / "note.txt").read_bytes() != b"new atomic note!", "backing file stored plaintext"

            # Verify independent CLI extraction decrypts every modified file byte-for-byte!
            verify_out = root / "rw-verify"
            cli_verify = subprocess.run([str(binary), "--source", str(rw_zone), "--zaf",
                                         str(rw_zone / zaf_name), "--password", password.decode(), "--no-cache",
                                         "--output", str(verify_out)],
                                        env=env, capture_output=True, timeout=10)
            assert cli_verify.returncode == 0, cli_verify.stderr
            assert (verify_out / "renamed_tiny.txt").read_bytes() == b"short-12byte"
            assert (verify_out / "boundary.bin").read_bytes() == boundary_data
            assert (verify_out / "note.txt").read_bytes() == b"new atomic note!"
            assert not (verify_out / "folder").exists()
            assert not (verify_out / "tiny.txt").exists()

            # 7. Daemon shutdown unmounts remaining drive and cleans empty directory.
            daemon.send_signal(signal.SIGTERM)
            assert daemon.wait(timeout=8) == 0, daemon.stderr.read()
            wait_for(lambda: not target2.is_mount(), description="vol-b unmount on shutdown")
            wait_for(lambda: not target2.exists(), description="vol-b dir cleanup on shutdown")
            assert not control_socket.exists(), "daemon shutdown left its control socket behind"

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
