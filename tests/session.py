import concurrent.futures
import ctypes
import os
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from extract import run


HEADER = struct.Struct("<4sBBHI")


def command(binary, directory, env, *args):
    try:
        return subprocess.run([binary, *args], cwd=directory, env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=8)
    except subprocess.TimeoutExpired:
        raise AssertionError("session command timed out") from None


def packet(endpoint, opcode, payload=b"", *, magic=b"DZAG", version=1, length=None):
    header = HEADER.pack(magic, version, opcode, 0, len(payload) if length is None else length)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(4)
        connection.connect(str(endpoint))
        connection.sendall(header + payload)
        try:
            connection.shutdown(socket.SHUT_WR)
            with connection.makefile("rb") as stream:
                header = stream.read(HEADER.size)
                if not header:
                    return None
                magic, version, response, flags, size = HEADER.unpack(header)
                assert (magic, version, flags) == (b"DZAG", 1, 0) and size <= 4096
                result = stream.read(size)
                assert len(result) == size, "truncated agent reply"
                return response, result
        except ConnectionResetError:
            return None


def identity(endpoint):
    opcode, payload = packet(endpoint, 1)
    assert opcode == 0x81
    version, reserved, count, pid = struct.unpack("<BBHI", payload)
    assert (version, reserved) == (1, 0) and pid > 0
    return count, pid


def check_protocol(endpoint):
    assert packet(endpoint, 1, magic=b"BAD!") is None, "accepted invalid magic"
    assert packet(endpoint, 1, version=2) is None, "accepted an unsupported version"
    assert packet(endpoint, 1, length=4097) is None, "accepted an oversized frame"
    assert packet(endpoint, 2, b"abc", length=14) is None, "accepted a truncated frame"

    too_long = struct.pack("<BBHIIH", 1, 0, 0, 10, 60, 1025) + bytes(1025)
    assert packet(endpoint, 2, too_long)[0] == 0x8f, "accepted an oversized password"
    assert packet(endpoint, 0x7f)[0] == 0x8f, "accepted an unknown opcode"

    scope = b"absolute-expiry"
    put = struct.pack("<BBHIIH", 1, 0, len(scope), 10, 1, 0) + scope
    get = struct.pack("<BBH", 1, 0, len(scope)) + scope
    assert packet(endpoint, 2, put) == (0x81, b"")
    deadline = time.monotonic() + 1.4
    observed = False
    while True:
        requested = time.monotonic()
        response, _ = packet(endpoint, 3, get)
        if response == 0x83:
            break
        assert response == 0x82
        assert requested < deadline, "repeated GET extended the absolute expiry"
        observed = True
        time.sleep(0.1)
    assert observed, "scoped entry was unavailable before its deadline"

    key_scope = bytes(range(32))
    for kind in (1, 2):
        put = struct.pack("<BBHIIH", kind, 0, len(key_scope), 10, 60, 1)
        assert packet(endpoint, 2, put + key_scope + bytes([kind]))[0] == 0x81, "could not store credential kind"
    for kind in (1, 2):
        get = struct.pack("<BBH", kind, 0, len(key_scope)) + key_scope
        opcode, payload = packet(endpoint, 3, get)
        assert opcode == 0x82 and payload[6:] == bytes([kind]), "key-file and archive scopes overlapped"
        assert packet(endpoint, 4, get)[0] == 0x81
    assert packet(endpoint, 3, struct.pack("<BBH", 2, 0, 0))[0] == 0x8f, "accepted unscoped ZAF password"

    scope = b"eviction"
    put = struct.pack("<BBHIIH", 1, 0, len(scope), 10, 60, 0) + scope
    get = struct.pack("<BBH", 1, 0, len(scope)) + scope
    for index in range(9):
        assert packet(endpoint, 2, put + bytes([index]))[0] == 0x8f, "accepted extra payload bytes"
        scoped_put = struct.pack("<BBHIIH", 1, 0, len(scope) + 1, 10, 60, 0) + scope + bytes([index])
        assert packet(endpoint, 2, scoped_put) == (0x81, b"")
    assert identity(endpoint)[0] == 8, "vault exceeded its entry limit"
    assert packet(endpoint, 4, get) == (0x81, b""), "eviction of a missing entry failed"
    first = struct.pack("<BBH", 1, 0, len(scope) + 1) + scope
    assert packet(endpoint, 3, first + b"\x00")[0] == 0x83, "oldest scope was not evicted"
    assert packet(endpoint, 4, first + b"\x08") == (0x81, b"")
    assert identity(endpoint)[0] == 7


def check_zaf_session(cli, root, fixtures, bracketed, wrong, endpoint, stop):
    fixture = fixtures / "ex2"
    reference = fixture / "plaintext"
    control = fixture / ".zcctl"
    if not reference.is_dir() or not control.is_file():
        return
    identities = list(fixture.glob("*.zaf"))
    assert len(identities) == 1, "disposable zone needs one ZAF fixture"
    files = sorted(reference.glob("*.txt"))
    assert len(files) == 4, "unexpected disposable zone files"

    zone = root / "zaf-zone"
    zone.mkdir()
    shutil.copyfile(control, zone / control.name)
    for file in files:
        shutil.copyfile(fixture / file.name, zone / file.name)

    source = ("--source", zone)
    zaf = ("--zaf", identities[0])
    seed = root / "zaf-seed"
    bad = cli(*source, *zaf, "--output", seed, "--password", wrong)
    assert bad.returncode != 0 and b"incorrect password" in bad.stderr, "wrong ZAF unlock password accepted"
    assert not endpoint.exists(), "failed ZAF unlock started a session agent"

    assert cli(*source, *zaf, "--output", seed, "--password", bracketed, "--ttl", "30s").returncode == 0
    assert identity(endpoint)[0] == 1

    out1 = root / "zaf-out-1"
    first = cli("--source", zone, "--zaf", identities[0], "--output", out1)
    assert first.returncode == 0 and not first.stderr, "zone export did not reuse cached ZAF password"
    for file in files:
        assert (out1 / file.name).read_bytes() == file.read_bytes(), "cached ZAF zone export differs"

    renamed_zaf = root / "moved-identity.zaf"
    shutil.copyfile(identities[0], renamed_zaf)
    out2 = root / "zaf-out-2"
    second = cli("--source", zone, "--zaf", renamed_zaf, "--output", out2)
    assert second.returncode == 0 and not second.stderr, "renamed ZAF did not reuse its cached password"
    for file in files:
        assert (out2 / file.name).read_bytes() == file.read_bytes(), "renamed ZAF zone export differs"

    shutil.copyfile(renamed_zaf, zone / "Test.ZAF")
    out3 = root / "zaf-out-3"
    discovered = cli("--source", zone, "--output", out3)
    assert discovered.returncode == 0 and not discovered.stderr, "discovery did not reuse the ZAF-scoped cache"
    for file in files:
        assert (out3 / file.name).read_bytes() == file.read_bytes(), "discovered ZAF session export differs"

    out4 = root / "zaf-out-4"
    for zaf_option in ((), ("--zaf", identities[0])):
        bypassed = cli(*source, "--no-cache", "--output", out4, *zaf_option)
        assert bypassed.returncode != 0 and not out4.exists(), "--no-cache reused cached ZAF password"
    stop()

    assert cli(*source, "--output", out4, "--password", bracketed).returncode == 0
    assert identity(endpoint)[0] == 1, "discovered ZAF export did not cache the supplied password"
    reused = cli(*source, *zaf, "--output", root / "zaf-out-5")
    assert reused.returncode == 0 and not reused.stderr, "explicit ZAF did not reuse the discovered credential"
    stop()
    print("Verified ZAF-scoped session unlock, zone export reuse, and rename invariance")


def main():
    binary, fixtures = map(Path, sys.argv[1:])
    binary = binary.resolve()
    try:
        password = (fixtures / "mock_password.txt").read_bytes().removesuffix(b"\r\n").removesuffix(b"\n")
    except FileNotFoundError:
        print("Skipped: local mock password fixture is missing")
        return 77
    if not (fixtures / "Test_clean.zed").is_file() or not (fixtures / "expected/test.txt").is_file():
        print("Skipped: local archive or expected fixture is missing")
        return 77

    with tempfile.TemporaryDirectory(prefix="dezed-session-") as temp:
        root = Path(temp)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            try:
                probe.bind(str(root / "probe"))
            except PermissionError:
                print("Skipped: Unix domain sockets are unavailable in this environment")
                return 77

        # Adopt detached children so the test can reap agents even in containers without an init reaper.
        adopt = sys.platform.startswith("linux") and ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0
        archive = root / "test.zed"
        shutil.copyfile(fixtures / "Test_clean.zed", archive)
        expected = (fixtures / "expected/test.txt").read_bytes()
        socket_dir = root / "dezed"
        endpoint = socket_dir / "agent.sock"
        env = dict(os.environ, XDG_RUNTIME_DIR=str(root))
        env.pop("DEZED_NO_SESSION", None)
        wrong = b"[an incorrect test password]"
        bracketed = b"[" + password + b"]"

        def cli(*args):
            return command(binary, root, env, *args)

        def extract(output, *args):
            return cli(archive, "--output", root / output, *args)

        def reap(pid):
            if not adopt:
                return
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                reaped, status = os.waitpid(pid, os.WNOHANG)
                if reaped == pid:
                    assert os.waitstatus_to_exitcode(status) == 0, "agent exited with an error"
                    return
                time.sleep(0.01)
            raise AssertionError("session agent did not exit")

        def stop():
            pid = identity(endpoint)[1] if endpoint.is_socket() else None
            assert cli("--lock").returncode == 0, "could not lock the session"
            assert not endpoint.exists(), "locking left a listening endpoint"
            if pid is not None:
                reap(pid)

        try:
            assert cli("--info", "--redact", archive).returncode == 0
            assert not socket_dir.exists(), "public inspection created a session directory"
            code, _ = run([binary, archive], root, password + b"\n", env=env)
            assert code == 0 and (root / "test.txt").read_bytes() == expected, "interactive extraction failed"
            assert stat.S_IMODE(socket_dir.stat().st_mode) == 0o700
            assert stat.S_IMODE(endpoint.stat().st_mode) == 0o600
            assert extract("interactive-reuse").returncode == 0, "extraction did not reuse the cached password"
            count, pid = identity(endpoint)
            assert count == 1
            opcode, payload = packet(endpoint, 6)
            assert opcode == 0x84
            entries, minimum, maximum = struct.unpack("<HII", payload)
            assert entries == 1 and 0 < minimum == maximum <= 900, "unexpected default cache lifetime"
            if sys.platform.startswith("linux"):
                linux_status = Path(f"/proc/{pid}/status").read_text().splitlines()
                assert any(line.startswith("VmLck:") and int(line.split()[1]) > 0 for line in linux_status)
                if os.geteuid() != 0:
                    try:
                        fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
                    except PermissionError:
                        pass
                    else:
                        os.close(fd)
                        raise AssertionError("the agent was dumpable by its user")

            opted_out = dict(env, DEZED_NO_SESSION="1")
            for flags, test_env in ((["--no-cache"], env), ([], opted_out)):
                code, report = run([binary, *flags, archive, "--output", root / "opt-out"],
                                   root, wrong + b"\n", env=test_env)
                assert code != 0 and b"incorrect password" in report, "session opt-out reused the cache"
            assert extract("after-opt-out").returncode == 0, "an opt-out changed the cache"

            stale_password = wrong[1:-1]
            put = struct.pack("<BBHIIH", 1, 0, 0, 10, 60, len(stale_password))
            assert packet(endpoint, 2, put + stale_password) == (0x81, b"")
            report = extract("stale-headless")
            assert report.returncode != 0 and b"incorrect password" in report.stderr
            code, report = run([binary, archive, "--output", root / "stale-retry"], root, password + b"\n", env=env)
            assert code == 0 and b"cached password did not unlock" in report, "stale password was not retried"
            assert extract("after-stale-retry").returncode == 0, "stale password was not updated"
            stop()
            stop()

            assert extract("explicit-opt-out", "--password", bracketed, "--no-cache").returncode == 0
            assert extract("explicit-wrong", "--password", wrong).returncode != 0
            assert not endpoint.exists(), "opt-out or failed extraction started a cache agent"

            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                def cache(index):
                    result = extract(f"explicit-{index}", "--password", bracketed)
                    assert result.returncode == 0 and not result.stderr, "concurrent cache update failed"
                    return identity(endpoint)[1]

                assert len(set(pool.map(cache, range(5)))) == 1, "multiple agents started concurrently"
            assert identity(endpoint)[0] == 1 and extract("explicit-reuse").returncode == 0
            check_protocol(endpoint)
            stop()
            check_zaf_session(cli, root, fixtures, bracketed, wrong, endpoint, stop)

            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stale:
                stale.bind(str(endpoint))
                endpoint.chmod(0o600)
            assert extract("invalid-ttl", "--password", bracketed, "--ttl", "2s").returncode != 0
            assert extract("short-ttl", "--password", bracketed, "--ttl", "10s").returncode == 0
            assert extract("reuse-before-expiry").returncode == 0, "unlocked session was not reusable"
            time.sleep(10.1)
            assert identity(endpoint)[0] == 0, "idle expiry did not clear the password"
            assert extract("reuse-after-expiry").returncode != 0, "expired password was accepted"

            pid = identity(endpoint)[1]
            os.kill(pid, signal.SIGTERM)
            reap(pid)
            deadline = time.monotonic() + 2
            while endpoint.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert not endpoint.exists(), "SIGTERM left the agent socket behind"
        finally:
            stop()

    print("Verified session reuse, opt-outs, stale recovery, protocol limits, expiry, and teardown")
    return 0


if __name__ == "__main__":
    sys.exit(main())
