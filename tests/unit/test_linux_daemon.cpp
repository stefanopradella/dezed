#include "desktop_prompt.hpp"
#include "fuse_mount.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

#define CHECK(cond) do { if (!(cond)) { std::cerr << "CHECK failed at line " << __LINE__ << ": " #cond "\n"; std::abort(); } } while (0)

namespace {

struct TempDir {
    fs::path path;
    TempDir() {
        path = fs::temp_directory_path() / ("dezed-unit-linux-" + std::to_string(getpid()) + "-" + std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

void testMountPointAllocation() {
    TempDir temp;
    const fs::path home = temp.path / "home";
    const fs::path source = temp.path / "usb-zone";
    fs::create_directories(home);
    fs::create_directories(source);
    setenv("HOME", home.c_str(), 1);

    fs::path p1, p2, p3, p4;
    bool c1 = false, c2 = false, c3 = false, c4 = false;

    // Two identically labeled drives get collision-safe sibling folders.
    CHECK(allocateDaemonFuseMountPoint(source, "WorkUSB", false, p1, c1));
    CHECK(c1 && p1.filename() == "dezed WorkUSB");
    CHECK(p1.parent_path().filename() == "ZoneCentral Mounts");

    CHECK(allocateDaemonFuseMountPoint(source, "WorkUSB", false, p2, c2));
    CHECK(c2 && p2.filename() == "dezed WorkUSB (2)");

    // Dot-prefixed label is sanitized so Nautilus shows it.
    CHECK(allocateDaemonFuseMountPoint(source, ".hidden", false, p3, c3));
    CHECK(c3 && p3.filename() == "dezed _hidden");

    // Read-only media gets explicit "(Read-Only)" suffix.
    CHECK(allocateDaemonFuseMountPoint(source, "Archive", true, p4, c4));
    CHECK(c4 && p4.filename() == "dezed Archive (Read-Only)");

    // Cleanup only removes owned empty directories.
    cleanupOwnedFuseMountPoint(p1, false);
    CHECK(fs::exists(p1));
    std::ofstream(p1 / "keep.txt") << "x";
    cleanupOwnedFuseMountPoint(p1, true);
    CHECK(fs::exists(p1));
    fs::remove(p1 / "keep.txt");
    cleanupOwnedFuseMountPoint(p1, true);
    CHECK(!fs::exists(p1));
    cleanupOwnedFuseMountPoint(p2, c2);
    cleanupOwnedFuseMountPoint(p3, c3);
    cleanupOwnedFuseMountPoint(p4, c4);
}

void testPromptHelperAndCancellation() {
    TempDir temp;
    const fs::path okScript = temp.path / "ok.sh";
    {
        std::ofstream out(okScript);
        out << "#!/bin/sh\nprintf 'secret-value\\n'\n";
    }
    chmod(okScript.c_str(), 0700);
    setenv("DEZED_PROMPT_HELPER", okScript.c_str(), 1);

    dezed::daemon::LinuxDesktopPrompter prompter;
    PasswordBuffer<char> pw;
    auto st = prompter.prompt({"Title", "Msg", "Vol", false, false}, pw);
    CHECK(st == dezed::daemon::PromptStatus::ok);
    CHECK(std::string(pw.data.data(), pw.size) == "secret-value");
    pw.clear();

    // Test cancellation via stopFd while prompt helper blocks.
    const fs::path sleepScript = temp.path / "sleep.sh";
    {
        std::ofstream out(sleepScript);
        out << "#!/bin/sh\nsleep 10\nprintf 'late\\n'\n";
    }
    chmod(sleepScript.c_str(), 0700);
    setenv("DEZED_PROMPT_HELPER", sleepScript.c_str(), 1);

    int pipefd[2];
    CHECK(pipe(pipefd) == 0);
    const char b = 1;
    CHECK(write(pipefd[1], &b, 1) == 1);
    dezed::daemon::LinuxDesktopPrompter cancellingPrompter(pipefd[0]);
    st = cancellingPrompter.prompt({"Title", "Msg", "Vol", true, false}, pw);
    CHECK(st == dezed::daemon::PromptStatus::cancelled);
    CHECK(pw.size == 0);
    close(pipefd[0]);
    close(pipefd[1]);
    unsetenv("DEZED_PROMPT_HELPER");
}

} // namespace

int main() {
    testMountPointAllocation();
    testPromptHelperAndCancellation();
    std::cout << "unit_linux_daemon: PASS\n";
    return 0;
}
