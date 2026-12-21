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


def run(command, directory, terminal_input):
    master, slave = pty.openpty()
    original_mode = termios.tcgetattr(slave)
    try:
        with subprocess.Popen(command, cwd=directory, stdin=slave, stdout=slave, stderr=slave) as child:
            try:
                output = bytearray()
                deadline = time.monotonic() + 5
                while b"Password: " not in output:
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


def main():
    binary, fixtures = map(Path, sys.argv[1:])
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

    print("Verified plaintext, password rejection, terminal restoration, damaged input, and no overwrite")
    return 0


if __name__ == "__main__":
    sys.exit(main())
