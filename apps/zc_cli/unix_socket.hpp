#pragma once

#include "session.hpp"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace dezed::unix_ipc {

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

inline bool sameUser(int fd) {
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

inline bool privateDirectory(int fd) {
    struct stat info{};
    return fstat(fd, &info) == 0 && S_ISDIR(info.st_mode) && info.st_uid == geteuid() &&
           (info.st_mode & 0077) == 0;
}

struct RuntimeDirectory {
    explicit RuntimeDirectory(const char* socketName) : socketName(socketName) {}

    const char* socketName;
    Fd directory;
    sockaddr_un address{};

    session::Result open(bool create) {
        const char* runtime = std::getenv("XDG_RUNTIME_DIR");
        const bool useXdg = runtime != nullptr && *runtime != '\0';
        if (useXdg) {
            if (*runtime != '/') {
                return session::Result::error;
            }
            const Fd base(::open(runtime, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            if (!base.valid()) {
                return errno == ENOENT && !create ? session::Result::missing : session::Result::error;
            }
            if (!privateDirectory(base.get())) {
                return session::Result::error;
            }
        }
        const std::string path = useXdg ? std::string(runtime) + "/dezed" :
                                        "/tmp/dezed-uid-" + std::to_string(geteuid());
        const std::string socketPath = path + "/" + socketName;
        if (socketPath.size() >= sizeof(address.sun_path)) {
            return session::Result::error;
        }
        if (create && mkdir(path.c_str(), 0700) != 0 && errno != EEXIST) {
            return session::Result::error;
        }
        directory.reset(::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (!directory.valid()) {
            return errno == ENOENT && !create ? session::Result::missing : session::Result::error;
        }
        if (!privateDirectory(directory.get())) {
            return session::Result::error;
        }
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
        return session::Result::ok;
    }

    session::Result socketStatus() const {
        struct stat info{};
        if (fstatat(directory.get(), socketName, &info, AT_SYMLINK_NOFOLLOW) != 0) {
            return errno == ENOENT ? session::Result::missing : session::Result::error;
        }
        return S_ISSOCK(info.st_mode) && info.st_uid == geteuid() && (info.st_mode & 0777) == 0600 ?
            session::Result::ok : session::Result::error;
    }

    bool removeSocket() const {
        return unlinkat(directory.get(), socketName, 0) == 0 || errno == ENOENT;
    }

    bool openLockFile(const char* name, Fd& lock) const {
        lock.reset(openat(directory.get(), name, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600));
        struct stat info{};
        return lock.valid() && fstat(lock.get(), &info) == 0 && S_ISREG(info.st_mode) &&
               info.st_uid == geteuid() && (info.st_mode & 0077) == 0;
    }
};

} // namespace dezed::unix_ipc
