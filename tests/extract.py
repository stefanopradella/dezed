import hashlib
import os
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path


def run(command, directory, terminal_input, env=None, prompt=b"Password: "):
    master, slave = pty.openpty()
    original_mode = termios.tcgetattr(slave)
    try:
        with subprocess.Popen(command, cwd=directory, stdin=slave, stdout=slave, stderr=slave, env=env) as child:
            try:
                output = bytearray()
                deadline = time.monotonic() + 5
                while prompt not in output:
                    remaining = max(0, deadline - time.monotonic())
                    assert select.select([master], [], [], remaining)[0], "password prompt timed out"
                    output.extend(os.read(master, 4096))
                assert not termios.tcgetattr(slave)[3] & termios.ECHO, "password echo was enabled"
                os.write(master, terminal_input)
                status = child.wait(timeout=5)
                assert termios.tcgetattr(slave) == original_mode, "terminal mode was not restored"
                while select.select([master], [], [], 0)[0]:
                    output.extend(os.read(master, 4096))
                return status, output
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(slave)
        os.close(master)


def run_without_terminal(command, directory):
    try:
        return subprocess.run(command, cwd=directory, stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    except subprocess.TimeoutExpired:
        raise AssertionError("non-interactive CLI command timed out") from None


def check_files(root, prefix=Path()):
    digests = {
        prefix / "test1.txt": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        prefix / "test2.txt": "cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34",
    }
    files = {file.relative_to(root) for file in root.rglob("*") if file.is_file()}
    assert files == digests.keys(), "extracted paths differ from the fixture manifest"
    for name, expected in digests.items():
        assert hashlib.sha256((root / name).read_bytes()).hexdigest() == expected, "extracted bytes differ"


def check_multiple_files(binary, archive, directory, password):
    code, _ = run([binary, archive], directory, password)
    assert code == 0, "could not extract the multi-file fixture to the current directory"
    check_files(directory)

    conflict = directory / "conflict"
    conflict.mkdir()
    existing = conflict / "test1.txt"
    existing.write_bytes(b"existing file")
    code, output = run([binary, archive, "--output", conflict], directory, password)
    assert code != 0 and b"already exists" in output, "a conflict did not stop multi-file extraction"
    assert list(conflict.iterdir()) == [existing], "a conflict left other output behind"
    assert existing.read_bytes() == b"existing file", "a conflict overwrote existing output"


def check_nested_files(binary, archive, directory, password, wrong_password):
    destination = directory / "output parent" / "nested files"
    code, output = run([binary, "--output", destination, archive], directory, wrong_password)
    assert code != 0 and b"incorrect password" in output, "wrong password was accepted for nested extraction"
    assert not destination.parent.exists(), "wrong password created the output directory"

    code, _ = run([binary, "--output", destination, archive], directory, password)
    assert code == 0, "could not extract the nested fixture to a new output directory"
    check_files(destination, Path("Folder1/Folder2"))
    assert list(directory.iterdir()) == [destination.parent], "nested files escaped the selected directory"

    existing = directory / "existing"
    (existing / "Folder1").mkdir(parents=True)
    code, _ = run([binary, archive, "--output=existing"], directory, password)
    assert code == 0, "could not extract into an existing directory tree"
    check_files(existing, Path("Folder1/Folder2"))

    blocked = directory / "blocked"
    outside = directory / "outside"
    blocked.mkdir()
    outside.mkdir()
    (blocked / "Folder1").symlink_to(outside, target_is_directory=True)
    code, output = run([binary, archive, "--output", blocked], directory, password)
    assert code != 0 and b"already exists" in output, "extraction accepted a directory symlink"
    assert not list(outside.iterdir()), "extraction followed an output symlink"


def check_info(binary, archive, directory, password, wrong_password):
    original = archive.read_bytes()
    env = dict(os.environ, TZ="UTC")
    command = [binary, "--info", archive.name]
    code, report = run(command, directory, password, env=env)
    assert code == 0, "could not inspect the archive"
    assert b"Encryption: AES-CBC-CTS - 256 bits" in report, "wrong encryption description"
    assert b"Created by: ZoneCentral 0.83.10 (Format v2)" in report, "wrong creator or format"
    assert b"Created on: Monday, December 21, 2026, 4:14:08 PM UTC" in report, "wrong creation time"
    assert b"  Test (password)" in report, "password recipient is missing"
    references = [line for line in report.splitlines() if line.endswith(b".zaf (ZAF reference)")]
    assert len(references) == 1, "expected the stored ZAF reference"

    code, report = run(command + ["--redact"], directory, password, env=env)
    assert code == 0, "could not inspect the archive with redaction"
    assert b"Created by: [redacted] (Format v2)" in report, "creator was disclosed"
    assert b"Created on: [redacted]" in report, "creation time was disclosed"
    assert b"  [redacted] (password)" in report and b"  Test (password)" not in report, "recipient was disclosed"
    assert b"  [redacted] (ZAF reference)" in report, "redacted ZAF reference is missing"
    assert references[0] not in report, "key-file name was disclosed"

    code, report = run(command, directory, wrong_password, env=env)
    assert code != 0 and b"incorrect password" in report, "info accepted the wrong password"
    assert b"Encryption:" not in report, "info reported properties after failed authentication"
    assert list(directory.iterdir()) == [archive], "info extracted files"
    assert archive.read_bytes() == original, "info modified the archive"


def check_password_options(binary, archive, directory, password, wrong_password, expected):
    # One wrapper also preserves a password that already has enclosing brackets.
    bracketed = b"[" + password + b"]"
    destination = "non-interactive output"
    result = run_without_terminal([binary, "-p", bracketed, "-o", destination, archive.name], directory)
    assert result.returncode == 0, "bracketed password extraction failed"
    assert not result.stderr, "password argument unexpectedly prompted or wrote to stderr"
    assert (directory / destination / "test.txt").read_bytes() == expected, "password option extracted wrong bytes"

    result = run_without_terminal([binary, "-i", "-r", b"--password=" + bracketed, archive.name], directory)
    assert result.returncode == 0 and b"[redacted] (password)" in result.stdout, "short info or redaction failed"
    assert not result.stderr, "password argument unexpectedly prompted or wrote to stderr"

    for value in (wrong_password, b""):
        result = run_without_terminal([binary, archive.name, "-i", "--password", value], directory)
        assert result.returncode != 0 and b"incorrect password" in result.stderr, "invalid password was accepted"
        assert b"Password:" not in result.stderr and not result.stdout, "invalid password triggered a prompt or report"

    result = run_without_terminal([binary, "-p", b"x" * 1025, archive.name], directory)
    assert result.returncode != 0 and b"invalid password argument" in result.stderr, "oversized password was accepted"

    bad_key = directory / "invalid.zaf"
    bad_key.write_bytes(b"invalid access file")
    result = run_without_terminal([binary, "--zaf", bad_key, "--info", archive.name], directory)
    assert result.returncode != 0 and b"ZAF key file" in result.stderr, "invalid ZAF went past preflight"
    assert b"password:" not in result.stderr.lower() and not result.stdout, "invalid ZAF prompted or produced a report"

    for flag in ("-h", "--help"):
        result = run_without_terminal([binary, flag], directory)
        options = (b"-i, --info", b"-k, --keyfile", b"--zaf-info", b"-p, --password", b"-o, --output",
                   b"-r, --redact", b"-h, --help")
        assert result.returncode == 0 and all(option in result.stdout for option in options), "help is incomplete"


def main():
    os.environ["DEZED_NO_SESSION"] = "1"
    binary, fixtures = map(Path, sys.argv[1:])
    fixtures = fixtures.resolve()
    try:
        password = (fixtures / "mock_password.txt").read_bytes()
    except FileNotFoundError:
        print("Skipped: local mock password fixture is missing")
        return 77
    password = password.removesuffix(b"\r\n").removesuffix(b"\n")
    expected = (fixtures / "expected/test.txt").read_bytes()
    wrong_password = b"wrong password" if password != b"wrong password" else b"invalid password"

    with tempfile.TemporaryDirectory(prefix="dezed-test-") as temp:
        directory = Path(temp)
        archive = directory / "Test.zed"
        output_file = directory / "test.txt"
        shutil.copyfile(fixtures / "Test_clean.zed", archive)
        command = [binary, archive.name]

        check_info(binary, archive, directory, password + b"\n", wrong_password + b"\n")
        print("Verified --info, redaction, and read-only behavior")

        for input_bytes in (wrong_password + b"\n", b"\n"):
            code, output = run(command, directory, input_bytes)
            assert code != 0 and b"incorrect password" in output, "wrong password was accepted"
            assert list(directory.iterdir()) == [archive], "wrong password left output behind"

        code, _ = run(command, directory, b"\x03")
        assert code != 0 and not output_file.exists(), "cancelling the prompt wrote a file"

        code, output = run(command, directory, b"x" * 1025 + b"\n")
        assert code != 0 and b"could not read a password" in output, "oversized password was accepted"
        assert not output_file.exists(), "oversized password wrote a file"

        truncated = directory / "truncated.zed"
        for archive_bytes in (archive.read_bytes()[:4096], b""):
            truncated.write_bytes(archive_bytes)
            code, output = run([binary, truncated.name], directory, password + b"\n")
            assert code != 0 and b"invalid or damaged" in output, "damaged archive was accepted"
            assert set(directory.iterdir()) == {archive, truncated}, "damaged archive left output behind"

        code, output = run(command, directory, password + b"\n")
        assert code == 0, "extraction failed"
        assert not password or password not in output, "the password appeared in terminal output"
        assert output_file.read_bytes() == expected, "extracted file differs from expected plaintext"

        output_file.write_bytes(b"existing file")
        code, output = run(command, directory, password + b"\n")
        assert code != 0 and b"already exists" in output, "existing output was not rejected"
        assert output_file.read_bytes() == b"existing file", "existing output was changed"
        assert set(directory.iterdir()) == {archive, truncated, output_file}, "temporary output was left behind"

        invalid_options = (["--output"], ["--output="], ["--output=one", "--output=two"],
                           ["--info", "--output=one"], ["--redact"], ["-p"], ["-p=one", "--password=two"])
        for options in invalid_options:
            invalid = run_without_terminal(command + list(options), directory)
            assert invalid.returncode != 0 and b"Usage:" in invalid.stderr, "invalid option was accepted"

        check_password_options(binary, archive, directory, password, wrong_password, expected)
        print("Verified CLI passwords, short aliases, and usage help")

        multiple = fixtures / "Test_multiple_files.zed"
        if multiple.is_file():
            multi_directory = directory / "multiple"
            multi_directory.mkdir()
            check_multiple_files(binary, multiple, multi_directory, password + b"\n")
            print("Verified multi-file extraction and conflict handling")
        else:
            print("Skipped multi-file extraction: local archive fixture is missing")

        nested = fixtures / "Test_nested.zed"
        if nested.is_file():
            nested_directory = directory / "nested"
            nested_directory.mkdir()
            check_nested_files(binary, nested, nested_directory, password + b"\n", wrong_password + b"\n")
            print("Verified nested extraction, --output, and symlink rejection")
        else:
            print("Skipped nested extraction: local archive fixture is missing")

    print("Verified plaintext, password rejection, terminal restoration, damaged input, and no overwrite")
    return 0


if __name__ == "__main__":
    sys.exit(main())
