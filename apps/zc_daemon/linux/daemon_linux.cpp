#include "daemon_config.hpp"
#include "daemon_linux.hpp"
#include "desktop_prompt.hpp"
#include "fuse_mount.hpp"
#include "gio_monitor.hpp"
#include "supervisor.hpp"
#include "worker.hpp"
#include "worker_ipc.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <mutex>
#include <poll.h>
#include <string>
#include <thread>
#include <unistd.h>

namespace dezed::daemon {
namespace {

volatile std::sig_atomic_t gStopDaemon = 0;

void onDaemonSignal(int) {
    gStopDaemon = 1;
}

class FuseMountAdapter final : public MountAdapter {
public:
    explicit FuseMountAdapter(int stopFd) : stopFd_(stopFd) {}

    bool mount(std::uint64_t zoneHandle, const MountSessionOptions& options,
               std::string& errorMessage) override {
        std::filesystem::path target;
        bool createdByUs = false;
        const bool readOnlyMedia = (options.requestedMode == MountMode::readOnly);
        if (!allocateDaemonFuseMountPoint(options.sourceRoot, options.volumeLabel, readOnlyMedia,
                                          target, createdByUs)) {
            errorMessage = "could not allocate mount point directory";
            return false;
        }
        FuseMountOptions fuseOpts;
        fuseOpts.writable = (options.requestedMode == MountMode::readWrite);
        fuseOpts.displayLabel = options.volumeLabel;
        fuseOpts.stopFd = stopFd_;
        fuseOpts.onReady = [&](const std::filesystem::path& readyPath) {
            if (options.onReady) {
                options.onReady(readyPath, options.requestedMode);
            }
        };
        const int rc = runFuseMountWithOptions(zoneHandle, options.sourceRoot, target, fuseOpts);
        cleanupOwnedFuseMountPoint(target, createdByUs);
        if (rc != EXIT_SUCCESS) {
            errorMessage = "FUSE mount exited with an error";
            return false;
        }
        return true;
    }

    void requestStop() override {
        // Triggered via stopFd_ pipe owned by runLinuxMountWorker.
    }

private:
    int stopFd_ = -1;
};

bool writeLine(int fd, std::string_view line) {
    while (!line.empty()) {
        const ssize_t n = ::write(fd, line.data(), line.size());
        if (n > 0) {
            line.remove_prefix(static_cast<std::size_t>(n));
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}

bool readLineFromFd(int fd, std::string& line) {
    line.clear();
    char ch = 0;
    while (line.size() < 16384) {
        const ssize_t n = ::read(fd, &ch, 1);
        if (n > 0) {
            if (ch == '\n') {
                return true;
            }
            line.push_back(ch);
        } else if (n == 0) {
            return !line.empty();
        } else if (errno != EINTR) {
            return false;
        }
    }
    return false;
}

// Optional test event monitor enabled only when DEZED_TEST_EVENT_FIFO is explicitly set.
class TestPipeVolumeMonitor final : public VolumeMonitor {
public:
    explicit TestPipeVolumeMonitor(std::string fifoPath) : fifoPath_(std::move(fifoPath)) {}
    ~TestPipeVolumeMonitor() override { stop(); }

    std::vector<VolumeDescriptor> enumerateInitial() override { return {}; }

    bool start(EventCallback onEvent) override {
        if (running_.exchange(true)) {
            return true;
        }
        onEvent_ = std::move(onEvent);
        reader_ = std::thread([this] {
            const int fd = ::open(fifoPath_.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                return;
            }
            std::string buffer;
            std::array<char, 2048> chunk{};
            while (running_.load()) {
                pollfd pfd{fd, POLLIN, 0};
                const int pr = ::poll(&pfd, 1, 100);
                if (pr <= 0) {
                    continue;
                }
                const ssize_t n = ::read(fd, chunk.data(), chunk.size());
                if (n <= 0) {
                    if (n == 0) {
                        break;
                    }
                    continue;
                }
                buffer.append(chunk.data(), static_cast<std::size_t>(n));
                std::size_t nl = 0;
                while ((nl = buffer.find('\n')) != std::string::npos) {
                    const std::string line = buffer.substr(0, nl);
                    buffer.erase(0, nl + 1);
                    // Format: arrived|removed\t<volumeId>\t<gen>\t<mountRoot>\t<label>\t<usb:0|1>\t<rw:0|1>
                    std::array<std::string, 7> parts;
                    std::size_t pos = 0;
                    std::size_t idx = 0;
                    while (idx < 7) {
                        const auto tab = line.find('\t', pos);
                        if (tab == std::string::npos) {
                            parts[idx++] = line.substr(pos);
                            break;
                        }
                        parts[idx++] = line.substr(pos, tab - pos);
                        pos = tab + 1;
                    }
                    if (idx >= 5 && onEvent_) {
                        VolumeEvent ev;
                        ev.kind = parts[0] == "removed" ? VolumeEventKind::removed : VolumeEventKind::arrived;
                        ev.volume.volumeId = parts[1];
                        ev.volume.generation = std::strtoull(parts[2].c_str(), nullptr, 10);
                        ev.volume.mountRoot = parts[3];
                        ev.volume.label = parts[4];
                        ev.volume.isUsb = (idx > 5 ? parts[5] == "1" : true);
                        ev.volume.isWritable = (idx > 6 ? parts[6] == "1" : false);
                        onEvent_(ev);
                    }
                }
            }
            ::close(fd);
        });
        return true;
    }

    void stop() override {
        if (!running_.exchange(false)) {
            return;
        }
        if (reader_.joinable()) {
            reader_.join();
        }
    }

private:
    std::string fifoPath_;
    EventCallback onEvent_;
    std::atomic<bool> running_{false};
    std::thread reader_;
};

} // namespace

int runLinuxDaemon() {
    gStopDaemon = 0;
    struct sigaction sa{};
    sa.sa_handler = onDaemonSignal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGHUP, &sa, nullptr);
    (void)dezed::ensureDefaultDaemonConfig(dezed::defaultDaemonConfigPath());

    std::unique_ptr<VolumeMonitor> monitor;
    if (const char* fifo = std::getenv("DEZED_TEST_EVENT_FIFO"); fifo != nullptr && *fifo != '\0') {
        monitor = std::make_unique<TestPipeVolumeMonitor>(fifo);
    } else {
        monitor = std::make_unique<GioVolumeMonitor>();
    }

    ProcessWorkerLauncher launcher;
    const bool enableRw = true;
    Supervisor supervisor(*monitor, launcher, SupervisorOptions{
        .isOwnMount = [](const VolumeDescriptor& v) { return isOwnDezedMountPath(v.mountRoot); },
        .onEvent = [](const WorkerEvent& ev) {
            if (ev.state == WorkerState::ready) {
                std::cerr << "dezed-daemon: mounted volume ("
                          << (ev.actualMode == MountMode::readWrite ? "rw" : "ro") << ")\n" << std::flush;
            } else if (ev.state == WorkerState::cancelled) {
                std::cerr << "dezed-daemon: unlock cancelled\n" << std::flush;
            } else if (ev.state == WorkerState::stopped) {
                std::cerr << "dezed-daemon: unmounted volume\n" << std::flush;
            } else if (ev.state == WorkerState::failed && ev.failure != WorkerFailure::notAZone) {
                std::cerr << "dezed-daemon: worker failed: " << ev.message << "\n" << std::flush;
            }
        },
        .onNotice = [](const WorkerEvent& ev) {
            if (!ev.message.empty()) {
                notifyDesktop("ZoneCentral", ev.message);
            }
        },
        .enableReadWrite = enableRw,
    });

    if (!supervisor.start()) {
        std::cerr << "dezed: could not start USB volume monitor\n";
        return EXIT_FAILURE;
    }

    while (!gStopDaemon) {
        ::pause();
    }
    supervisor.stop();
    return EXIT_SUCCESS;
}

int runLinuxMountWorker() {
    std::string line;
    if (!readLineFromFd(STDIN_FILENO, line)) {
        return EXIT_FAILURE;
    }
    WorkerStartRequest request;
    if (!decodeWorkerStartRequest(line, request)) {
        return EXIT_FAILURE;
    }

    int stopPipe[2]{-1, -1};
    if (pipe2(stopPipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        return EXIT_FAILURE;
    }

    static std::atomic<int> gSignalStopWrite{-1};
    gSignalStopWrite.store(stopPipe[1]);
    struct sigaction sa{};
    sa.sa_handler = [](int) {
        const int fd = gSignalStopWrite.load();
        if (fd >= 0) {
            const char b = 1;
            const auto ignored = ::write(fd, &b, 1);
            (void)ignored;
        }
    };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGHUP, &sa, nullptr);
    (void)dezed::ensureDefaultDaemonConfig(dezed::defaultDaemonConfigPath());

    std::atomic<bool> stopFlag{false};
    std::atomic<bool> watcherDone{false};
    std::thread stdinWatcher([&] {
        pollfd pfd{STDIN_FILENO, POLLIN, 0};
        std::array<char, 64> buf{};
        while (!watcherDone.load()) {
            const int pr = ::poll(&pfd, 1, 100);
            if (pr <= 0) {
                continue;
            }
            const ssize_t n = ::read(STDIN_FILENO, buf.data(), buf.size());
            if (n <= 0 || std::string_view(buf.data(), static_cast<std::size_t>(n)).find("stop") != std::string_view::npos) {
                stopFlag.store(true);
                const char b = 1;
                const auto ignored = ::write(stopPipe[1], &b, 1);
                (void)ignored;
                break;
            }
        }
    });

    std::mutex emitMutex;
    LinuxDesktopPrompter prompter(stopPipe[0]);
    FuseMountAdapter mounter(stopPipe[0]);
    SystemSessionCache cache;
    WorkerDependencies deps;
    deps.emit = [&](const WorkerEvent& ev) {
        std::lock_guard lock(emitMutex);
        (void)writeLine(STDOUT_FILENO, encodeWorkerEvent(ev));
    };
    deps.stopFlag = &stopFlag;
    const int rc = runMountWorkerSession(request, prompter, mounter, cache, deps);

    watcherDone.store(true);
    if (stdinWatcher.joinable()) {
        stdinWatcher.join();
    }
    gSignalStopWrite.store(-1);
    ::close(stopPipe[0]);
    ::close(stopPipe[1]);
    return rc;
}

} // namespace dezed::daemon
