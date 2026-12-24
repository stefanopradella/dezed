import concurrent.futures
import errno
import mmap
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

from extract import run, run_without_terminal


def check_arguments(binary, directory):
    source = directory / "argument zone"
    source.mkdir()
    (source / ".zcctl").touch()
    nested = source / "nested"
    nested.mkdir()
    alias = directory / "mount alias"
    alias.symlink_to(nested, target_is_directory=True)
    nonempty = directory / "nonempty"
    nonempty.mkdir()
    (nonempty / "existing").touch()
    command = [binary, "--source", source, "--zaf", "Test.zaf", "--mount"]
    for target, expected in (
        (source, b"must not overlap"),
        (directory, b"must not overlap"),
        (nested, b"must not overlap"),
        (alias, b"must not overlap"),
        (nonempty, b"empty directory"),
        (directory / "absent", b"existing directory"),
    ):
        result = run_without_terminal([*command, target], directory)
        assert result.returncode != 0 and expected in result.stderr, result.stderr

    archive = directory / "archive.zed"
    archive.touch()
    result = run_without_terminal([binary, archive, "--zaf", "Test.zaf", "--mount", nonempty], directory)
    assert result.returncode != 0 and b"requires a ZoneCentral source directory" in result.stderr
    result = run_without_terminal([*command, nonempty, "--info"], directory)
    assert result.returncode != 0 and b"Usage:" in result.stderr
    result = run_without_terminal([binary, "--source", source, "--mount", "--mount"], directory)
    assert result.returncode != 0 and b"Usage:" in result.stderr


def wait_for_mount(child, target):
    deadline = time.monotonic() + 5
    while not target.is_mount():
        assert child.poll() is None, "dezed exited before mounting the zone"
        assert time.monotonic() < deadline, "mount did not appear"
        time.sleep(0.02)


def check_view(target, expected, empty_files):
    assert {file.name for file in target.iterdir()} == {*expected, "nested"}, "incorrect root entries"
    assert {file.name for file in (target / "nested").iterdir()} == empty_files, "incorrect paged directory listing"
    copied = target.parent / "copied tree"
    shutil.copytree(target, copied)
    for name, plaintext in expected.items():
        entry = target / name
        assert entry.stat().st_size == len(plaintext), "incorrect mounted size"
        assert (copied / name).read_bytes() == plaintext, "copy differs from expected plaintext"
        with entry.open("rb", buffering=0) as stream:
            if plaintext:
                with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mapping:
                    assert mapping[:] == plaintext, "mapped file differs from expected plaintext"
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as workers:
                for offset, data in zip(
                    (0, 1, 511, 512, len(plaintext)),
                    workers.map(lambda offset: os.pread(stream.fileno(), 37, offset),
                                (0, 1, 511, 512, len(plaintext))),
                ):
                    assert data == plaintext[offset:offset + 37], "positional read differs from expected plaintext"

    try:
        (target / "new file").touch()
    except OSError as error:
        assert error.errno == errno.EROFS, error
    else:
        raise AssertionError("mounted filesystem accepted a write")


def check_mount(command, password, target, unmount, check, stop_with_signal=False, env=None):
    master, slave = pty.openpty()
    with tempfile.TemporaryFile() as errors:
        try:
            original_mode = termios.tcgetattr(slave)
            with subprocess.Popen(command, stdin=slave, stderr=subprocess.PIPE, stdout=errors, env=env) as child:
                try:
                    prompt = bytearray()
                    deadline = time.monotonic() + 5
                    while b"ZAF password: " not in prompt:
                        remaining = max(0, deadline - time.monotonic())
                        assert select.select([child.stderr], [], [], remaining)[0], "ZAF prompt timed out"
                        data = os.read(child.stderr.fileno(), 4096)
                        assert data, prompt
                        prompt.extend(data)
                    assert not termios.tcgetattr(slave)[3] & termios.ECHO, "password echo was enabled"
                    os.write(master, password + b"\n")
                    wait_for_mount(child, target)
                    assert termios.tcgetattr(slave) == original_mode, "terminal settings changed"
                    check()
                    if stop_with_signal:
                        child.send_signal(signal.SIGINT)
                    else:
                        subprocess.run([unmount, "-u", target], check=True, timeout=5)
                    assert child.wait(timeout=5) == 0, "mount process failed during unmount"
                    assert not target.is_mount(), "mount remained attached"
                finally:
                    if target.is_mount():
                        subprocess.run([unmount, "-uz", target], timeout=5, check=False)
                    if child.poll() is None:
                        child.kill()
                    child.wait(timeout=5)
                    if child.returncode:
                        sys.stderr.buffer.write(child.stderr.read())
        finally:
            os.close(slave)
            os.close(master)


def main():
    binary, fixtures = (Path(argument).resolve() for argument in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="dezed-mount-") as temporary:
        directory = Path(temporary)
        check_arguments(binary, directory)

        fixture = fixtures / "ex2"
        identities = list(fixture.glob("*.zaf"))
        reference = fixture / "plaintext"
        control = fixture / ".zcctl"
        password_file = fixtures / "mock_password.txt"
        if not (len(identities) == 1 and reference.is_dir() and control.is_file() and password_file.is_file()):
            print("Live mount test requires the disposable zone fixture")
            return 77
        password = password_file.read_bytes().removesuffix(b"\n").removesuffix(b"\r")
        expected = {file.name: file.read_bytes() for file in reference.glob("*.txt")}
        assert expected, "disposable zone has no reference files"
        source = directory / "encrypted zone"
        target = directory / "mounted zone"
        source.mkdir()
        target.mkdir()
        shutil.copyfile(control, source / control.name)
        for name in expected:
            shutil.copyfile(fixture / name, source / name)

        command = [binary, "--source", source, "--zaf", identities[0], "--mount", target]
        code, output = run(command, directory, b"incorrect test password\n", prompt=b"ZAF password: ")
        assert code != 0 and b"incorrect password" in output and not target.is_mount()

        discovered = [binary, "--source", source, "--mount", target]
        nested_identity = source / "nested identity"
        nested_identity.mkdir()
        shutil.copyfile(identities[0], nested_identity / "Test.ZAF")
        linked_identity = source / "linked.zaf"
        linked_identity.symlink_to(identities[0])
        result = run_without_terminal(discovered, directory)
        assert result.returncode != 0 and b"no ZAF file in the source directory matches" in result.stderr
        default = run_without_terminal(discovered[:-1], directory)
        assert default.returncode != 0 and b"no ZAF file in the source directory matches" in default.stderr
        linked_identity.unlink()
        shutil.rmtree(nested_identity)

        unmount = shutil.which("fusermount3")
        if unmount is None:
            print("Live mount test requires fusermount3")
            return 77
        try:
            os.close(os.open("/dev/fuse", os.O_RDWR | os.O_CLOEXEC))
        except OSError as error:
            print(f"Live mount test cannot access /dev/fuse: {error.strerror}")
            return 77

        nested = source / "nested"
        nested.mkdir()
        empty_files = {f"{index:04d}-{'x' * 110}.txt" for index in range(300)}
        for name in empty_files:
            (nested / name).touch()
        check_mount(command, password, target, unmount, lambda: check_view(target, expected, empty_files))

        invalid = source / "00-invalid.zaf"
        invalid.write_bytes(b"invalid test key file")
        shutil.copyfile(identities[0], source / "Test.ZAF")
        explicit = run_without_terminal([*discovered, "--zaf", invalid], directory)
        assert explicit.returncode != 0 and b"could not read or unlock the ZAF key file" in explicit.stderr
        code, output = run(discovered, directory, b"incorrect test password\n", prompt=b"ZAF password: ")
        assert code != 0 and output.count(b"ZAF password: ") == 1 and b"incorrect password" in output

        hidden_source = source.with_name(".encrypted zone")
        source.rename(hidden_source)
        test_home = directory / "test home"
        test_home.mkdir()
        default_target = test_home / "ZoneCentral Mounts" / "_encrypted zone"

        def check_discovered_view():
            for name, plaintext in expected.items():
                assert (default_target / name).read_bytes() == plaintext, "discovered ZAF mount differs from plaintext"

        check_mount([binary, "--source", hidden_source, "--mount"], password, default_target, unmount,
                    check_discovered_view, stop_with_signal=True, env={**os.environ, "HOME": str(test_home)})
    return 0


if __name__ == "__main__":
    sys.exit(main())
