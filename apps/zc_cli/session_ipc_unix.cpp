#include "session_agent.hpp"
#include "session_ipc.hpp"

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>

#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#include <sys/syscall.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

extern char** environ;

namespace session {
namespace {

constexpr char SOCKET_NAME[] = "agent.sock";
constexpr int STARTUP_FD = 3;
constexpr auto STARTUP_TIMEOUT = std::chrono::seconds(3);
volatile std::sig_atomic_t stopRequested = 0;
volatile std::sig_atomic_t signalWriter = -1;
int signalReader = -1;

class Fd {
public:
    explicit Fd(int fd = -1) : fd_(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() { reset(); }

    int get() const { return fd_; }
    bool valid() const { return fd_ >= 0; }
    void reset(int fd = -1) {
        if (valid()) {
            ::close(fd_);
        }
        fd_ = fd;
    }

private:
    int fd_;
};

bool prepareFd(int fd, bool nonblocking) {
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
        return false;
    }
    const int flags = nonblocking ? fcntl(fd, F_GETFL) : 0;
    return !nonblocking || (flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
}

bool makePipe(Fd& reader, Fd& writer) {
    int pair[2];
    if (pipe(pair) != 0) {
        return false;
    }
    reader.reset(pair[0]);
    writer.reset(pair[1]);
    return prepareFd(reader.get(), true) && prepareFd(writer.get(), true);
}

bool waitFor(int fd, short events, Clock::time_point deadline) {
    pollfd descriptors[2]{{fd, events, 0}, {signalReader, POLLIN, 0}};
    while (!stopRequested) {
        const auto delay = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
        if (delay <= 0) {
            break;
        }
        const int result = poll(descriptors, 2, static_cast<int>(delay));
        if (result < 0 && errno == EINTR) {
            continue;
        }
        return result > 0 && !stopRequested && descriptors[1].revents == 0 && descriptors[0].revents != 0;
    }
    return false;
}

bool sameUser(int fd) {
#ifdef __linux__
    ucred peer{};
    socklen_t size = sizeof(peer);
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 &&
           size == sizeof(peer) && peer.uid == geteuid();
#else
    uid_t user;
    gid_t group;
    return getpeereid(fd, &user, &group) == 0 && user == geteuid();
#endif
}

bool prepareSocket(int fd) {
    if (!prepareFd(fd, true)) {
        return false;
    }
#ifdef SO_NOSIGPIPE
    const int enabled = 1;
    return setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) == 0;
#else
    return true;
#endif
}

bool privateDirectory(int fd) {
    struct stat info{};
    return fstat(fd, &info) == 0 && S_ISDIR(info.st_mode) && info.st_uid == geteuid() &&
           (info.st_mode & 0077) == 0;
}

struct RuntimeDirectory {
    Fd directory;
    sockaddr_un address{};

    Result open(bool create) {
        const char* runtime = std::getenv("XDG_RUNTIME_DIR");
        const bool useXdg = runtime != nullptr && *runtime != '\0';
        if (useXdg) {
            if (*runtime != '/') {
                return Result::error;
            }
            const Fd base(::open(runtime, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            if (!base.valid()) {
                return errno == ENOENT && !create ? Result::missing : Result::error;
            }
            if (!privateDirectory(base.get())) {
                return Result::error;
            }
        }
        const std::string path = useXdg ? std::string(runtime) + "/dezed" :
                                        "/tmp/dezed-uid-" + std::to_string(geteuid());
        const std::string socketPath = path + "/" + SOCKET_NAME;
        if (socketPath.size() >= sizeof(address.sun_path)) {
            return Result::error;
        }
        if (create && mkdir(path.c_str(), 0700) != 0 && errno != EEXIST) {
            return Result::error;
        }
        directory.reset(::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (!directory.valid()) {
            return errno == ENOENT && !create ? Result::missing : Result::error;
        }
        if (!privateDirectory(directory.get())) {
            return Result::error;
        }
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
        return Result::ok;
    }

    Result socketStatus() const {
        struct stat info{};
        if (fstatat(directory.get(), SOCKET_NAME, &info, AT_SYMLINK_NOFOLLOW) != 0) {
            return errno == ENOENT ? Result::missing : Result::error;
        }
        return S_ISSOCK(info.st_mode) && info.st_uid == geteuid() && (info.st_mode & 0777) == 0600 ?
            Result::ok : Result::error;
    }
};

Result connectAgent(const RuntimeDirectory& runtime, Fd& fd) {
    const auto entry = runtime.socketStatus();
    if (entry != Result::ok) {
        return entry;
    }
    fd.reset(socket(AF_UNIX, SOCK_STREAM, 0));
    if (!fd.valid() || !prepareSocket(fd.get())) {
        return Result::error;
    }
    if (connect(fd.get(), reinterpret_cast<const sockaddr*>(&runtime.address), sizeof(runtime.address)) != 0) {
        int error = errno;
        if (error == EINPROGRESS) {
            socklen_t size = sizeof(error);
            if (!waitFor(fd.get(), POLLOUT, Clock::now() + IO_TIMEOUT) ||
                getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &error, &size) != 0) {
                return Result::error;
            }
        }
        if (error != 0) {
            return error == ENOENT || error == ECONNREFUSED ? Result::missing : Result::error;
        }
    }
    return sameUser(fd.get()) ? Result::ok : Result::error;
}

bool acquireSpawnLock(const RuntimeDirectory& runtime, Fd& lock) {
    lock.reset(openat(runtime.directory.get(), "agent.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                      0600));
    struct stat info{};
    if (!lock.valid() || fstat(lock.get(), &info) != 0 || !S_ISREG(info.st_mode) ||
        info.st_uid != geteuid() || (info.st_mode & 0077) != 0) {
        return false;
    }
    const auto deadline = Clock::now() + STARTUP_TIMEOUT;
    while (flock(lock.get(), LOCK_EX | LOCK_NB) != 0) {
        if ((errno != EWOULDBLOCK && errno != EINTR) || Clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    return true;
}

bool executablePath(std::span<char> path) {
#ifdef __APPLE__
    auto size = static_cast<std::uint32_t>(path.size());
    return _NSGetExecutablePath(path.data(), &size) == 0;
#else
#ifdef __linux__
    constexpr char SELF[] = "/proc/self/exe";
#else
    constexpr char SELF[] = "/proc/curproc/file";
#endif
    const auto size = readlink(SELF, path.data(), path.size());
    if (size < 0 || static_cast<std::size_t>(size) >= path.size()) {
        return false;
    }
    path[static_cast<std::size_t>(size)] = '\0';
    return true;
#endif
}

bool spawnAgent() {
    std::array<char, 4096> executable{};
    Fd reader;
    Fd writer;
    if (!executablePath(executable) || !makePipe(reader, writer)) {
        return false;
    }

    // Keep the readiness descriptor separate from the stdio redirected by spawn.
    Fd notify(fcntl(writer.get(), F_DUPFD_CLOEXEC, STARTUP_FD + 1));
    writer.reset();
    posix_spawn_file_actions_t actions;
    if (!notify.valid() || posix_spawn_file_actions_init(&actions) != 0) {
        return false;
    }
    const bool configured = posix_spawn_file_actions_adddup2(&actions, notify.get(), STARTUP_FD) == 0 &&
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0 &&
        posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) == 0 &&
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0;
    char flag[] = "--run-agent";
    char* argv[] = {executable.data(), flag, nullptr};
    pid_t child;
    const bool started = configured && posix_spawn(&child, executable.data(), &actions, nullptr, argv, environ) == 0;
    posix_spawn_file_actions_destroy(&actions);
    notify.reset();
    if (!started) {
        return false;
    }
    char ready = 0;
    if (waitFor(reader.get(), POLLIN, Clock::now() + STARTUP_TIMEOUT) && read(reader.get(), &ready, 1) == 1) {
        return ready == 1;
    }
    kill(child, SIGTERM);
    waitpid(child, nullptr, WNOHANG);
    return false;
}

void requestStop(int) {
    const int saved = errno;
    stopRequested = 1;
    if (signalWriter >= 0) {
        const char signal = 1;
        const auto ignored = write(signalWriter, &signal, 1);
        (void)ignored;
    }
    errno = saved;
}

bool setupSignals(Fd& reader, Fd& writer) {
    if (!makePipe(reader, writer)) {
        return false;
    }
    signalReader = reader.get();
    signalWriter = writer.get();
    struct sigaction action{};
    action.sa_handler = requestStop;
    sigemptyset(&action.sa_mask);
    return signal(SIGPIPE, SIG_IGN) != SIG_ERR && sigaction(SIGTERM, &action, nullptr) == 0 &&
           sigaction(SIGINT, &action, nullptr) == 0 &&
           sigaction(SIGHUP, &action, nullptr) == 0;
}

bool harden(Agent& agent) {
    const rlimit limit{0, 0};
    if (setrlimit(RLIMIT_CORE, &limit) != 0) {
        return false;
    }
#ifdef __linux__
    // AddressSanitizer replaces libc's mlock with a no-op. Lock the actual vault pages in every build.
    return prctl(PR_SET_DUMPABLE, 0) == 0 && prctl(PR_GET_DUMPABLE) == 0 &&
           syscall(SYS_mlock, &agent, sizeof(agent)) == 0;
#else
    return mlock(&agent, sizeof(agent)) == 0;
#endif
}

bool listenAgent(Agent& agent, const RuntimeDirectory& runtime, Fd& startup) {
    Fd listener(socket(AF_UNIX, SOCK_STREAM, 0));
    if (!listener.valid() || !prepareSocket(listener.get())) {
        return false;
    }
    umask(0077);
    if (bind(listener.get(), reinterpret_cast<const sockaddr*>(&runtime.address), sizeof(runtime.address)) != 0) {
        return false;
    }
    const auto unlinkSocket = [&runtime] { unlinkat(runtime.directory.get(), SOCKET_NAME, 0); };
    if (fchmodat(runtime.directory.get(), SOCKET_NAME, 0600, 0) != 0 || runtime.socketStatus() != Result::ok ||
        listen(listener.get(), 16) != 0) {
        unlinkSocket();
        return false;
    }
    const char ready = 1;
    if (write(startup.get(), &ready, 1) != 1) {
        unlinkSocket();
        return false;
    }
    startup.reset();

    while (!stopRequested) {
        const auto wait = agent.nextWait();
        if (wait.count() <= 0 || runtime.socketStatus() != Result::ok) {
            break;
        }
        if (!waitFor(listener.get(), POLLIN, Clock::now() + wait)) {
            continue;
        }
        Fd client(accept(listener.get(), nullptr, nullptr));
        if (!client.valid() || !prepareSocket(client.get()) || !sameUser(client.get())) {
            continue;
        }
        const auto deadline = Clock::now() + IO_TIMEOUT;
        if (!receiveFrame(client.get(), agent.frame, deadline)) {
            agent.frame.clear();
            continue;
        }
        const bool locked = agent.reply(static_cast<std::uint32_t>(getpid()));
        if (locked) {
            unlinkSocket();
            listener.reset();
        }
        sendFrame(client.get(), agent.frame, deadline);
        agent.frame.clear();
        if (locked) {
            return true;
        }
    }
    unlinkSocket();
    return true;
}

template <typename Bytes, typename Transfer>
bool transfer(Connection connection, Bytes bytes, Clock::time_point deadline, short events, Transfer call) {
    while (!bytes.empty()) {
        if (stopRequested || Clock::now() >= deadline) {
            return false;
        }
        const auto size = call(static_cast<int>(connection), bytes.data(), bytes.size());
        if (size > 0) {
            bytes = bytes.subspan(static_cast<std::size_t>(size));
        } else if (size == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
            return false;
        } else if (errno != EINTR && !waitFor(static_cast<int>(connection), events, deadline)) {
            return false;
        }
    }
    return true;
}

} // namespace

bool readBytes(Connection connection, std::span<std::uint8_t> bytes, Clock::time_point deadline) {
    return transfer(connection, bytes, deadline, POLLIN, [](int fd, std::uint8_t* data, std::size_t size) {
        return recv(fd, data, size, 0);
    });
}

bool writeBytes(Connection connection, std::span<const std::uint8_t> bytes, Clock::time_point deadline) {
    return transfer(connection, bytes, deadline, POLLOUT, [](int fd, const std::uint8_t* data, std::size_t size) {
#ifdef MSG_NOSIGNAL
        return send(fd, data, size, MSG_NOSIGNAL);
#else
        return send(fd, data, size, 0);
#endif
    });
}

Result exchange(Frame& frame, bool startAgent) {
    RuntimeDirectory runtime;
    auto result = runtime.open(startAgent);
    if (result != Result::ok) {
        return result;
    }
    Fd fd;
    result = connectAgent(runtime, fd);
    if (result != Result::ok && startAgent) {
        Fd lockFile;
        if (!acquireSpawnLock(runtime, lockFile)) {
            return Result::error;
        }
        result = connectAgent(runtime, fd);
        if (result == Result::missing) {
            const auto entry = runtime.socketStatus();
            if (entry == Result::error || (entry == Result::ok &&
                unlinkat(runtime.directory.get(), SOCKET_NAME, 0) != 0 && errno != ENOENT) || !spawnAgent()) {
                return Result::error;
            }
            result = connectAgent(runtime, fd);
        }
    }
    if (result != Result::ok) {
        return result;
    }
    const auto deadline = Clock::now() + IO_TIMEOUT;
    return sendFrame(fd.get(), frame, deadline) && receiveFrame(fd.get(), frame, deadline) ? Result::ok : Result::error;
}

int runAgent() {
    Fd startup(STARTUP_FD);
    struct stat notification{};
    if (fstat(startup.get(), &notification) != 0 || !S_ISFIFO(notification.st_mode) || setsid() < 0) {
        return EXIT_FAILURE;
    }
    Agent agent;
    RuntimeDirectory runtime;
    Fd signals;
    Fd signalSink;
    if (!setupSignals(signals, signalSink) || runtime.open(false) != Result::ok || !harden(agent)) {
        return EXIT_FAILURE;
    }
    const bool served = listenAgent(agent, runtime, startup);
    agent.clear();
#ifdef __linux__
    syscall(SYS_munlock, &agent, sizeof(agent));
#else
    munlock(&agent, sizeof(agent));
#endif
    signalWriter = -1;
    return served ? EXIT_SUCCESS : EXIT_FAILURE;
}

} // namespace session
