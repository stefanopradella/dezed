#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "daemon_config.hpp"
#include "daemon_win.hpp"
#include "desktop_prompt_win.hpp"
#include "supervisor.hpp"
#include "volume_monitor_win.hpp"
#include "winfsp_mount.hpp"
#include "worker.hpp"
#include "worker_ipc.hpp"

#include <atomic>
#include <mutex>
#include <string>
#include <thread>

namespace dezed::daemon {
namespace {

class WinFspMountAdapter final : public MountAdapter {
public:
    explicit WinFspMountAdapter(const std::atomic<bool>* stopFlag) : stopFlag_(stopFlag) {}

    bool mount(std::uint64_t zoneHandle, const MountSessionOptions& options,
               std::string& errorMessage) override {
        dezed::fs::WinFspMountOptions winOpts;
        winOpts.writable = (options.requestedMode == MountMode::readWrite);
        winOpts.displayLabel = options.volumeLabel;
        winOpts.sourceRoot = options.sourceRoot.string();
        winOpts.stopFlag = stopFlag_;
        winOpts.onReady = [&](const std::string& mp) {
            if (options.onReady) {
                options.onReady(mp, options.requestedMode);
            }
        };
        return dezed::fs::runWinFspMount(zoneHandle, winOpts, errorMessage) == 0;
    }

    void requestStop() override {}

private:
    const std::atomic<bool>* stopFlag_ = nullptr;
};

bool writeStdoutLine(std::string_view line) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    return WriteFile(out, line.data(), static_cast<DWORD>(line.size()), &written, nullptr) != FALSE &&
           written == line.size();
}

bool readStdinLine(std::string& line) {
    line.clear();
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    char ch = 0;
    DWORD read = 0;
    while (line.size() < 16384 && ReadFile(in, &ch, 1, &read, nullptr) && read == 1) {
        if (ch == '\n') {
            return true;
        }
        line.push_back(ch);
    }
    return !line.empty();
}

} // namespace

bool lockWindowsDaemonMounts() {
    const UINT message = RegisterWindowMessageW(L"dezed-lock-mounts-v1");
    if (!message) return false;
    HWND window = nullptr;
    while ((window = FindWindowExW(nullptr, window, L"dezed-usb-volume-monitor", nullptr))) {
        DWORD_PTR result = 0;
        if (!SendMessageTimeoutW(window, message, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK,
                                 30000, &result) || result != 1) {
            return false;
        }
    }
    return true;
}
bool remountWindowsDaemonMounts() {
    const UINT message = RegisterWindowMessageW(L"dezed-remount-v1");
    if (!message) return false;
    bool found = false;
    HWND window = nullptr;
    while ((window = FindWindowExW(nullptr, window, L"dezed-usb-volume-monitor", nullptr))) {
        found = true;
        DWORD_PTR result = 0;
        if (!SendMessageTimeoutW(window, message, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK,
                                 30000, &result) || result != 1) return false;
    }
    return found;
}
int runWindowsDaemon() {
    // Also detach when invoked through an older startup entry or from a shell.
    FreeConsole();
    (void)dezed::ensureDefaultDaemonConfig(dezed::defaultDaemonConfigPath());
    dezed::fs::cleanupStaleExplorerDriveEntries();
    Supervisor* supervisorPtr = nullptr;
    WindowsVolumeMonitor monitor([&] { if (supervisorPtr) supervisorPtr->lockMounts(); },
                                 [&] { if (supervisorPtr) supervisorPtr->remount(); });
    ProcessWorkerLauncher launcher;
    Supervisor supervisor(monitor, launcher, SupervisorOptions{
        .isOwnMount = [](const VolumeDescriptor&) { return false; },
        .onEvent = nullptr,
        .onNotice = nullptr,
        .enableReadWrite = true,
    });
    supervisorPtr = &supervisor;
    if (!supervisor.start()) {
        return 1;
    }
    // Wait until terminated or session ends.
    HANDLE stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!stopEvent) {
        supervisor.stop();
        dezed::fs::cleanupStaleExplorerDriveEntries();
        return 1;
    }
    WaitForSingleObject(stopEvent, INFINITE);
    CloseHandle(stopEvent);
    supervisor.stop();
    dezed::fs::cleanupStaleExplorerDriveEntries();
    return 0;
}

int runWindowsMountWorker() {
    std::string line;
    if (!readStdinLine(line)) {
        return 1;
    }
    WorkerStartRequest request;
    if (!decodeWorkerStartRequest(line, request)) {
        return 1;
    }

    std::atomic<bool> stopFlag{false};
    WindowsDesktopPrompter prompter;
    WinFspMountAdapter mounter(&stopFlag);
    SystemSessionCache cache;

    std::thread stdinWatcher([&] {
        std::string cmd;
        while (readStdinLine(cmd)) {
            if (cmd.find("stop") != std::string::npos) {
                break;
            }
        }
        stopFlag.store(true);
        prompter.cancel();
    });
    stdinWatcher.detach();

    std::mutex emitMutex;
    WorkerDependencies deps;
    deps.emit = [&](const WorkerEvent& ev) {
        std::lock_guard lock(emitMutex);
        (void)writeStdoutLine(encodeWorkerEvent(ev));
    };
    deps.stopFlag = &stopFlag;

    return runMountWorkerSession(request, prompter, mounter, cache, deps);
}

} // namespace dezed::daemon
