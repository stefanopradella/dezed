#include "daemon_linux.hpp"
#include "supervisor.hpp"
#include "unix_socket.hpp"

#include <csignal>
#include <iostream>
#include <poll.h>
#include <sys/file.h>

namespace dezed::daemon {
namespace {

using session::Result;
using unix_ipc::Fd;
using unix_ipc::RuntimeDirectory;
using unix_ipc::sameUser;

constexpr char socketName[] = "daemon.sock";
constexpr char lockCommand = 'L';
constexpr char remountCommand = 'R';
constexpr char acknowledged = 'A';
volatile std::sig_atomic_t signalWriter = -1;

void onStopSignal(int) {
    const int saved = errno;
    if (signalWriter >= 0) {
        const char stop = 1;
        const auto written = write(signalWriter, &stop, sizeof(stop));
        (void)written;
    }
    errno = saved;
}

bool setupSignals(Fd& reader, Fd& writer) {
    int pipe[2];
    if (pipe2(pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        return false;
    }
    reader.reset(pipe[0]);
    writer.reset(pipe[1]);
    signalWriter = writer.get();
    struct sigaction action{};
    action.sa_handler = onStopSignal;
    sigemptyset(&action.sa_mask);
    // A worker can close its command pipe while the daemon is stopping it.
    return std::signal(SIGPIPE, SIG_IGN) != SIG_ERR && sigaction(SIGTERM, &action, nullptr) == 0 &&
           sigaction(SIGINT, &action, nullptr) == 0 && sigaction(SIGHUP, &action, nullptr) == 0;
}

Result sendCommand(char command) {
    RuntimeDirectory runtime{socketName};
    if (const auto result = runtime.open(false); result != Result::ok) {
        return result;
    }
    if (const auto result = runtime.socketStatus(); result != Result::ok) {
        return result;
    }
    const Fd connection(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (!connection.valid()) {
        return Result::error;
    }
    if (connect(connection.get(), reinterpret_cast<const sockaddr*>(&runtime.address), sizeof(runtime.address)) != 0) {
        return errno == ENOENT || errno == ECONNREFUSED ? Result::missing : Result::error;
    }
    if (!sameUser(connection.get()) || send(connection.get(), &command, sizeof(command), MSG_NOSIGNAL) != 1) {
        return Result::error;
    }
    char reply = 0;
    pollfd ready{connection.get(), POLLIN, 0};
    return poll(&ready, 1, 30000) > 0 && recv(connection.get(), &reply, sizeof(reply), MSG_TRUNC) == 1 &&
           reply == acknowledged ? Result::ok : Result::error;
}

void handleCommand(int listener, Supervisor& supervisor) {
    const Fd connection(accept4(listener, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
    if (!connection.valid() || !sameUser(connection.get())) {
        return;
    }
    pollfd ready{connection.get(), POLLIN, 0};
    char command = 0;
    if (poll(&ready, 1, 1000) <= 0 || recv(connection.get(), &command, sizeof(command), MSG_TRUNC) != 1) {
        return;
    }
    if (command == lockCommand) {
        supervisor.lockMounts();
    } else if (command == remountCommand) {
        supervisor.remount();
    } else {
        return;
    }
    (void)send(connection.get(), &acknowledged, sizeof(acknowledged), MSG_NOSIGNAL);
}

bool controlLoop(int listener, int stopFd, Supervisor& supervisor) {
    pollfd descriptors[]{{listener, POLLIN, 0}, {stopFd, POLLIN, 0}};
    for (;;) {
        const int result = poll(descriptors, 2, -1);
        if (result < 0 && errno == EINTR) {
            continue;
        }
        if (descriptors[1].revents & POLLIN) {
            return true;
        }
        if (result < 0 || !(descriptors[0].revents & POLLIN)) {
            return false;
        }
        handleCommand(listener, supervisor);
    }
}

} // namespace

bool lockLinuxDaemonMounts() {
    return sendCommand(lockCommand) != Result::error;
}

bool remountLinuxDaemonMounts() {
    return sendCommand(remountCommand) == Result::ok;
}

int serveLinuxDaemon(Supervisor& supervisor) {
    RuntimeDirectory runtime{socketName};
    Fd daemonLock;
    if (runtime.open(true) != Result::ok || !runtime.openLockFile("daemon.lock", daemonLock) ||
        flock(daemonLock.get(), LOCK_EX | LOCK_NB) != 0) {
        std::cerr << "dezed: could not acquire the daemon runtime lock\n";
        return EXIT_FAILURE;
    }

    // Only the daemon holding the lock may replace a stale socket or mount drives.
    const Fd listener(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (!listener.valid() || runtime.socketStatus() == Result::error || !runtime.removeSocket()) {
        std::cerr << "dezed: could not prepare the daemon control socket\n";
        return EXIT_FAILURE;
    }
    const mode_t originalMask = umask(0177);
    const int bound = bind(listener.get(), reinterpret_cast<const sockaddr*>(&runtime.address), sizeof(runtime.address));
    umask(originalMask);
    if (bound != 0) {
        std::cerr << "dezed: could not bind the daemon control socket\n";
        return EXIT_FAILURE;
    }
    Fd stopReader;
    Fd stopWriter;
    bool ok = runtime.socketStatus() == Result::ok && listen(listener.get(), 16) == 0 &&
              setupSignals(stopReader, stopWriter);
    if (!ok) {
        std::cerr << "dezed: could not set up daemon controls\n";
    } else if (!supervisor.start()) {
        std::cerr << "dezed: could not start USB volume monitor\n";
        ok = false;
    } else {
        ok = controlLoop(listener.get(), stopReader.get(), supervisor);
        supervisor.stop();
    }
    signalWriter = -1;
    (void)runtime.removeSocket();
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}

} // namespace dezed::daemon
