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


def run_without_terminal(command, directory, env=None):
    try:
        return subprocess.run(command, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=5)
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

    (conflict / "test2.txt").mkdir()
    command = [binary, archive, "--force", "--output", conflict]
    code, output = run(command, directory, password)
    assert code != 0 and b"already exists" in output, "--force accepted a directory in place of a file"
    assert existing.read_bytes() == b"existing file", "--force replaced a file before checking all conflicts"
    (conflict / "test2.txt").rmdir()

    code, _ = run(command, directory, password)
    assert code == 0, "--force could not replace and create files in the same extraction"
    check_files(conflict)


def check_nested_files(binary, archive, directory, password, wrong_password):
    destination = directory / "output parent" / "nested files"
    code, output = run([binary, "--output", destination, archive], directory, wrong_password)
    assert code != 0 and b"incorrect password" in output, "wrong password was accepted for nested extraction"
    assert not destination.parent.exists(), "wrong password created the output directory"

    code, _ = run([binary, "--output", destination, "--source", archive], directory, password)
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
    for options in ([], ["--force"]):
        code, output = run([binary, archive, "--output", blocked, *options], directory, password)
        assert code != 0 and b"already exists" in output, "extraction accepted a directory symlink"
    assert not list(outside.iterdir()), "extraction followed an output symlink"


def check_info(binary, archive, directory):
    original = archive.read_bytes()
    env = dict(os.environ, TZ="UTC")
    command = [binary, "--info", archive.name]
    result = run_without_terminal(command, directory, env=env)
    assert result.returncode == 0 and not result.stderr, "could not inspect the archive without a password"
    report = result.stdout
    assert b"Encryption: AES-CBC-CTS - 256 bits" in report, "wrong encryption description"
    assert b"Created by: ZoneCentral 0.83.10 (Format v2)" in report, "wrong creator or format"
    assert b"Created on: Monday, December 21, 2026, 4:14:08 PM UTC" in report, "wrong creation time"
    assert b"  Test (password)" in report, "password recipient is missing"
    references = [line for line in report.splitlines() if line.endswith(b".zaf (ZAF reference)")]
    assert len(references) == 1, "expected the stored ZAF reference"

    result = run_without_terminal(command + ["--redact"], directory, env=env)
    assert result.returncode == 0 and not result.stderr, "could not inspect the archive with redaction"
    report = result.stdout
    assert b"Created by: [redacted] (Format v2)" in report, "creator was disclosed"
    assert b"Created on: [redacted]" in report, "creation time was disclosed"
    assert b"  [redacted] (password)" in report and b"  Test (password)" not in report, "recipient was disclosed"
    assert b"  [redacted] (ZAF reference)" in report, "redacted ZAF reference is missing"
    assert references[0] not in report, "key-file name was disclosed"

    result = run_without_terminal([*command, "--password", "unused"], directory, env=env)
    assert result.returncode != 0 and b"Usage:" in result.stderr, "info accepted an extraction password"
    assert not result.stdout, "info reported properties for incompatible options"
    assert list(directory.iterdir()) == [archive], "info extracted files"
    assert archive.read_bytes() == original, "info modified the archive"


def check_password_options(binary, archive, directory, password, wrong_password, expected):
    # One wrapper also preserves a password that already has enclosing brackets.
    bracketed = b"[" + password + b"]"
    destination = "non-interactive output"
    result = run_without_terminal([binary, "--password", bracketed, "--output", destination, archive.name], directory)
    assert result.returncode == 0, "bracketed password extraction failed"
    assert not result.stderr, "password argument unexpectedly prompted or wrote to stderr"
    assert (directory / destination / "test.txt").read_bytes() == expected, "password option extracted wrong bytes"

    result = run_without_terminal([binary, b"--password=" + bracketed, "--output", "equals output", archive.name], directory)
    assert result.returncode == 0 and not result.stderr, "inline password argument failed"

    for value in (wrong_password, b""):
        result = run_without_terminal([binary, archive.name, "--password", value], directory)
        assert result.returncode != 0 and b"incorrect password" in result.stderr, "invalid password was accepted"
        assert b"Password:" not in result.stderr and not result.stdout, "invalid password triggered a prompt or report"

    result = run_without_terminal([binary, "--password", b"x" * 1025, archive.name], directory)
    assert result.returncode != 0 and b"invalid password argument" in result.stderr, "oversized password was accepted"

    bad_key = directory / "invalid.zaf"
    bad_key.write_bytes(b"invalid access file")
    result = run_without_terminal([binary, "--zaf", bad_key, "--info", archive.name], directory)
    assert result.returncode != 0 and b"ZAF key file" in result.stderr, "invalid ZAF went past preflight"
    assert b"password:" not in result.stderr.lower() and not result.stdout, "invalid ZAF prompted or produced a report"

    result = run_without_terminal([binary, "--help"], directory)
    options = (b"--info", b"--zaf", b"--zaf-info", b"--source PATH", b"--password", b"--output", b"--force",
               b"--redact", b"--help", b"--version", b"--no-cache", b"--ttl", b"--lock")
    assert result.returncode == 0 and all(option in result.stdout for option in options), "help is incomplete"
    for removed in ("--unlock", "--session-status", "--session", "--no-session", "--keyfile",
                    "-i", "-r", "-p", "-o", "-k", "-s", "-h"):
        if removed.startswith("--"):
            assert removed.encode() not in result.stdout, "help advertises a removed option"
        invalid = run_without_terminal([binary, removed], directory)
        assert invalid.returncode != 0 and b"Usage:" in invalid.stderr, "removed option was accepted"
    assert (b"--remount" in result.stdout) == (b"unmount daemon drives" in result.stdout), \
        "help advertises remount inconsistently with daemon support"

    result = run_without_terminal([binary, "--version"], directory)
    assert result.returncode == 0 and result.stdout.startswith(b"dezed ") and not result.stderr
    assert b"Copyright" in result.stdout and b"GPL-3.0-or-later" in result.stdout


def check_force(command, directory, output_file, password, wrong_password, expected):
    sibling = directory / "keep.txt"
    output_file.symlink_to(sibling)
    sibling.write_bytes(b"unrelated file")
    command = [*command, "--force"]
    code, output = run(command, directory, password)
    assert code != 0 and b"already exists" in output, "--force accepted a file symlink"
    assert output_file.is_symlink() and sibling.read_bytes() == b"unrelated file", "--force modified a symlink"

    output_file.unlink()
    os.link(sibling, output_file)
    code, output = run(command, directory, wrong_password)
    assert code != 0 and b"incorrect password" in output, "--force accepted a wrong password"
    assert output_file.read_bytes() == b"unrelated file", "a failed unlock replaced existing output"

    before = set(directory.iterdir())
    code, _ = run(command, directory, password)
    assert code == 0, "--force did not overwrite an existing file in the current directory"
    assert output_file.read_bytes() == expected, "replacement differs from expected plaintext"
    assert sibling.read_bytes() == b"unrelated file", "--force modified a second name for the same file"
    assert set(directory.iterdir()) == before, "--force left temporary files behind"


def check_source_option(binary, archive, directory, password, expected, fixtures):
    source = directory / "source file.zed"
    shutil.copyfile(archive, source)
    destination = directory / "named source output"
    result = run_without_terminal([binary, "--source", source.name, "--output", destination,
                                   "--password", b"[" + password + b"]"], directory)
    assert result.returncode == 0 and not result.stderr, "named source extraction failed"
    assert (destination / "test.txt").read_bytes() == expected, "named source extracted wrong bytes"

    result = run_without_terminal([binary, f"--source={source.name}", "--info", "--redact"], directory)
    assert result.returncode == 0 and b"[redacted] (password)" in result.stdout, "named source inspection failed"

    for options in (["--source"], ["--source="], ["--source", source, "--source", archive],
                    ["--source", source, archive], [archive, "--source", source], ["--lock", "--source", source]):
        result = run_without_terminal([binary, *options], directory)
        assert result.returncode != 0 and b"Usage:" in result.stderr, "invalid source options were accepted"

    result = run_without_terminal([binary, "--source", "missing.zed"], directory)
    assert result.returncode != 0 and b"could not access the source path" in result.stderr, "missing source accepted"

    zone = directory / "zone source"
    zone.mkdir()
    control = zone / ".zcctl"
    destination = directory / "zone output"
    command = [binary, "--source", zone, "--output", destination, "--zaf", directory / "unused.zaf"]

    def check_directory_error(diagnostic, args=command):
        result = run_without_terminal(args, directory)
        assert result.returncode != 0 and diagnostic in result.stderr, "directory source reported the wrong error"
        assert b"password" not in result.stderr.lower(), "directory source attempted to unlock"
        assert not result.stdout and not destination.exists(), "directory source produced output"

    check_directory_error(b"no .zcctl")
    control.mkdir()
    check_directory_error(b"must be a regular file")
    control.rmdir()
    control.symlink_to(source)
    check_directory_error(b"must be a regular file")
    control.unlink()
    control.write_bytes(b"test control file")
    check_directory_error(b"invalid or damaged zone control file", [binary, "--source", zone, "--info", "--redact"])
    for identity_options in ([], ["--zaf", directory / "unused.zaf"]):
        check_directory_error(b"requires --output DIR", [binary, "--source", zone, *identity_options])

    fixture = fixtures / "ex1" / "enc" / ".zcctl"
    if not fixture.is_file():
        fixture = fixtures / "ex1" / ".zcctl"
    if fixture.is_file():
        shutil.copyfile(fixture, control)
        result = run_without_terminal([binary, "--source", zone, "--info", "--redact"], directory)
        assert result.returncode == 0 and not result.stderr, "fixture zone inspection failed"
        assert b"metadata (unauthenticated)" in result.stdout, "zone authentication was implied"
        assert b"AES-CBC-CTS-3 - 256 bits" in result.stdout, "incorrect zone cipher"
        assert result.stdout.count(b"[redacted] (ZAF reference)") == 2, "incorrect zone access entries"
        assert all(field + b": [redacted]" in result.stdout for field in (b"Label", b"Drive", b"Path"))
        check_directory_error(b"could not read or unlock the ZAF key file")
        result = run_without_terminal([binary, "--source", zone, "--output", destination], directory)
        assert result.returncode != 0 and b"Use --zaf FILE" in result.stderr
        assert not destination.exists(), "zone source created an output directory without authentication"


def check_zone_zaf_discovery(binary, directory, source, key, files, password):
    destination = directory / "discovered zone output"
    command = [binary, "--source", source, "--output", destination, "--no-cache"]
    invalid = source / "00-invalid.zaf"
    invalid.write_bytes(b"not a ZAF")
    nested = source / "nested keys"
    nested.mkdir()
    shutil.copyfile(key, nested / "Test.zaf")
    link = source / "linked.zaf"
    link.symlink_to(key)

    absent = run_without_terminal(command, directory)
    assert absent.returncode != 0 and b"no ZAF file in the source directory matches" in absent.stderr
    assert not destination.exists(), "discovery used a nested or symlinked access file"
    link.unlink()
    shutil.rmtree(nested)

    shutil.copyfile(key, source / "Test.ZAF")
    bracketed = b"[" + password + b"]"
    explicit = run_without_terminal([*command, "--zaf", invalid, "--password", bracketed], directory)
    assert explicit.returncode != 0 and b"could not read or unlock the ZAF key file" in explicit.stderr
    assert not destination.exists(), "explicit ZAF fell back to a discovered access file"

    wrong = run_without_terminal([*command, "--password", b"[incorrect test password]"], directory)
    assert wrong.returncode != 0 and b"incorrect password" in wrong.stderr
    assert not destination.exists(), "discovery exported data with an incorrect password"

    code, output = run(command, directory, password + b"\n", prompt=b"ZAF password: ")
    assert code == 0 and output.count(b"ZAF password: ") == 1, "discovery did not unlock with one prompt"

    automated = directory / "discovered command-line output"
    result = run_without_terminal([binary, source, "--output", automated, "--no-cache", "--password", bracketed], directory)
    assert result.returncode == 0 and not result.stderr, "discovery did not accept the supplied password"
    for file in files:
        expected = file.read_bytes()
        assert (destination / file.name).read_bytes() == expected, "prompted zone export differs"
        assert (automated / file.name).read_bytes() == expected, "command-line zone export differs"

    conflict = run_without_terminal([*command, "--password", bracketed], directory)
    assert conflict.returncode != 0 and b"a conflicting output path already exists" in conflict.stderr
    existing = destination / files[0].name
    existing.write_bytes(b"old output")
    forced = run_without_terminal([*command, "--force", "--password", bracketed], directory)
    assert forced.returncode == 0 and not forced.stderr, "--force failed with a discovered ZAF"
    assert existing.read_bytes() == files[0].read_bytes(), "discovered ZAF export did not replace output"


def check_disposable_zone(binary, fixtures, directory, password):
    fixture = fixtures / "ex2"
    reference = fixture / "plaintext"
    control = fixture / ".zcctl"
    if not reference.is_dir() or not control.is_file():
        return

    identities = list(fixture.glob("*.zaf"))
    assert len(identities) == 1, "disposable zone needs one ZAF fixture"
    files = sorted(reference.glob("*.txt"))
    assert len(files) == 4, "unexpected disposable zone references"

    source = directory / "disposable zone"
    output = directory / "disposable output"
    source.mkdir()
    shutil.copyfile(control, source / control.name)
    for file in files:
        shutil.copyfile(fixture / file.name, source / file.name)
    command = [binary, "--source", source, "--output", output, "--zaf", identities[0], "--no-cache"]

    code, _ = run(command, directory, password + b"\n", prompt=b"ZAF password: ")
    assert code == 0, "disposable zone export failed"
    expected = {file.name for file in files}
    assert {file.name for file in output.iterdir()} == expected, "unexpected disposable export files"
    for name in expected:
        assert (output / name).read_bytes() == (reference / name).read_bytes(), "zone plaintext differs"

    linked_source = directory / "disposable zone link"
    linked_source.symlink_to(source, target_is_directory=True)
    linked_output = directory / "disposable linked output"
    code, _ = run([binary, "--source", linked_source, "--output", linked_output, "--zaf", identities[0],
                   "--no-cache"], directory, password + b"\n", prompt=b"ZAF password: ")
    assert code == 0, "disposable zone export through symlinked root failed"
    for name in expected:
        assert (linked_output / name).read_bytes() == (reference / name).read_bytes(), "symlinked zone plaintext differs"

    check_zone_zaf_discovery(binary, directory, source, identities[0], files, password)

    test2_dir = fixture / "test2"
    test2_zed = fixture / "test2.zed"
    if test2_dir.is_dir() and test2_zed.is_file():
        result = run_without_terminal([binary, "--source", test2_zed, "--info", "--redact",
                                       "--zaf", identities[0]], directory)
        assert result.returncode == 0 and not result.stderr, "archive inspection did not match the public ZAF"
        assert b"Encrypted container information" in result.stdout
        test2_ref = directory / "disposable test2 reference"
        result = run_without_terminal([binary, "--source", test2_zed, "--zaf", identities[0],
                                       "--output", test2_ref, "--no-cache",
                                       "--password", b"[" + password + b"]"], directory)
        assert result.returncode == 0 and not result.stderr, "disposable test2.zed extraction failed"
        test2_source = directory / "disposable test2 zone"
        test2_source.mkdir()
        shutil.copyfile(control, test2_source / control.name)
        shutil.copytree(test2_dir, test2_source / "test2")
        test2_output = directory / "disposable test2 output"
        result = run_without_terminal([binary, "--source", test2_source, "--zaf", identities[0],
                                       "--output", test2_output, "--no-cache",
                                       "--password", b"[" + password + b"]"], directory)
        assert result.returncode == 0 and not result.stderr, "disposable test2 zone export failed"
        ref_files = sorted(file.name for file in test2_ref.iterdir() if file.is_file())
        out_files = sorted(file.name for file in (test2_output / "test2").iterdir() if file.is_file())
        assert out_files == ref_files and len(ref_files) >= 6, "unexpected disposable test2 export manifest"
        for name in ref_files:
            assert (test2_output / "test2" / name).read_bytes() == (test2_ref / name).read_bytes(), (
                f"test2 zone plaintext differs for {name}"
            )
    print("Verified disposable zone authentication and byte-for-byte export (including short files and merged final chunks)")


def main():
    os.environ["DEZED_NO_SESSION"] = "1"
    binary, fixtures = map(Path, sys.argv[1:])
    fixtures = fixtures.resolve()
    try:
        password = (fixtures / "mock_password.txt").read_bytes()
    except FileNotFoundError:
        print("Skipped: local mock password fixture is missing")
        return 77
    archive_fixture = fixtures / "Test_clean.zed"
    expected_fixture = fixtures / "expected/test.txt"
    if not archive_fixture.is_file() or not expected_fixture.is_file():
        print("Skipped: local archive or expected fixture is missing")
        return 77

    password = password.removesuffix(b"\r\n").removesuffix(b"\n")
    expected = expected_fixture.read_bytes()
    wrong_password = b"wrong password" if password != b"wrong password" else b"invalid password"

    with tempfile.TemporaryDirectory(prefix="dezed-test-") as temp:
        directory = Path(temp)
        archive = directory / "Test.zed"
        output_file = directory / "test.txt"
        shutil.copyfile(archive_fixture, archive)
        command = [binary, archive.name]

        check_info(binary, archive, directory)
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
        output_file.unlink()
        check_force(command, directory, output_file, password + b"\n", wrong_password + b"\n", expected)

        invalid_options = (["--output"], ["--output="], ["--output=one", "--output=two"],
                           ["--info", "--output=one"], ["--redact"], ["--password"], ["--password=one", "--password=two"],
                           ["--info", "--force"], ["--force", "--force"], ["--force=true"])
        for options in invalid_options:
            invalid = run_without_terminal(command + list(options), directory)
            assert invalid.returncode != 0 and b"Usage:" in invalid.stderr, "invalid option was accepted"

        check_password_options(binary, archive, directory, password, wrong_password, expected)
        print("Verified CLI passwords, version, and usage help")

        check_source_option(binary, archive, directory, password, expected, fixtures)
        print("Verified --source extraction, inspection, and directory validation")
        check_disposable_zone(binary, fixtures, directory, password)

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

    print("Verified plaintext, password rejection, terminal restoration, damaged input, and --force")
    return 0


if __name__ == "__main__":
    sys.exit(main())
