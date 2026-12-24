#include "fuse_mount.hpp"

#define FUSE_USE_VERSION 31
#include <fuse.h>

#include <array>
#include <cerrno>
#include <climits>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <memory>
#include <pthread.h>
#include <unistd.h>
#include <utility>

namespace {

namespace fs = std::filesystem;

bool containsDirectory(const fs::path& ancestor, fs::path path, std::error_code& error) {
    for (;;) {
        const bool equivalent = fs::equivalent(ancestor, path, error);
        if (equivalent || error) {
            return equivalent;
        }
        auto parent = path.parent_path();
        if (parent == path) {
            return false;
        }
        path = std::move(parent);
    }
}

int fuseError(int status) {
    switch (status) {
    case ZC_OK: return 0;
    case ZC_INVALID_ARGUMENT: return -EINVAL;
    case ZC_ZONE_NOT_FOUND: return -ENOENT;
    case ZC_ZONE_NOT_DIRECTORY: return -ENOTDIR;
    case ZC_ZONE_IS_DIRECTORY: return -EISDIR;
    case ZC_ZONE_STALE: return -ESTALE;
    case ZC_ZONE_BAD_HANDLE: return -EBADF;
    case ZC_ZONE_NAME_TOO_LONG: return -ENAMETOOLONG;
    case ZC_ZONE_ACCESS_DENIED: return -EACCES;
    default: return -EIO;
    }
}

zc_zone_handle currentZone() {
    return *static_cast<const zc_zone_handle*>(fuse_get_context()->private_data);
}

const char* zonePath(const char* path) {
    return path[1] == '\0' ? "." : path + 1;
}

struct stat fileStat(const zc_zone_entry& entry) {
    struct stat info{};
    info.st_mode = entry.is_directory ? S_IFDIR | 0500 : S_IFREG | 0400;
    info.st_nlink = entry.link_count;
    info.st_uid = getuid();
    info.st_gid = getgid();
    info.st_size = entry.size;
    info.st_blksize = 4096;
    info.st_blocks = entry.size / 512 + (entry.size % 512 != 0);
    info.st_mtim = {entry.modified_seconds, entry.modified_nanoseconds};
    info.st_atim = info.st_mtim;
    info.st_ctim = info.st_mtim;
    return info;
}

int getAttributes(const char* path, struct stat* info, fuse_file_info*) {
    zc_zone_entry entry{};
    const int status = zc_zone_stat(currentZone(), zonePath(path), &entry);
    if (status == ZC_OK) {
        *info = fileStat(entry);
    }
    return fuseError(status);
}

int readDirectory(const char* path, void* output, fuse_fill_dir_t fill, off_t offset,
                  fuse_file_info*, fuse_readdir_flags) {
    if (offset < 0) {
        return -EINVAL;
    }
    const auto zone = currentZone();
    const auto* directory = zonePath(path);
    zc_zone_entry entry{};
    const int status = zc_zone_stat(zone, directory, &entry);
    if (status != ZC_OK) {
        return fuseError(status);
    }
    if (!entry.is_directory) {
        return -ENOTDIR;
    }
    constexpr auto flags = static_cast<fuse_fill_dir_flags>(0);
    if (offset == 0 && fill(output, ".", nullptr, 1, flags)) {
        return 0;
    }
    if (offset <= 1 && fill(output, "..", nullptr, 2, flags)) {
        return 0;
    }
    // Each cookie is the next position in the directory's fixed listing.
    auto index = static_cast<size_t>(offset < 2 ? 0 : offset - 2);
    std::array<char, NAME_MAX + 1> name;
    for (;; ++index) {
        const int result = zc_zone_readdir(zone, directory, index, name.data(), name.size(), &entry);
        if (result == ZC_ZONE_END) {
            return 0;
        }
        if (result != ZC_OK) {
            return fuseError(result);
        }
        if (index > static_cast<uint64_t>(std::numeric_limits<off_t>::max()) - 3) {
            return -EOVERFLOW;
        }
        const auto info = fileStat(entry);
        if (fill(output, name.data(), &info, static_cast<off_t>(index + uint64_t{3}), flags)) {
            return 0;
        }
    }
}

int openFile(const char* path, fuse_file_info* file) {
    if ((file->flags & O_ACCMODE) != O_RDONLY || (file->flags & O_TRUNC)) {
        return -EROFS;
    }
    return fuseError(zc_zone_file_open(currentZone(), zonePath(path), &file->fh));
}

int readFile(const char*, char* output, size_t size, off_t offset, fuse_file_info* file) {
    if (size > INT_MAX) {
        return -EOVERFLOW;
    }
    size_t count = 0;
    const int status = zc_zone_read(currentZone(), file->fh, offset, output, size, &count);
    return status == ZC_OK ? static_cast<int>(count) : fuseError(status);
}

int releaseFile(const char*, fuse_file_info* file) {
    return fuseError(zc_zone_file_close(currentZone(), file->fh));
}

constexpr std::array stopSignals{SIGINT, SIGTERM, SIGHUP};
pthread_t mountThread;
struct fuse* activeMount = nullptr;

void stopMount(int signal) {
    // Interrupt the event loop even when Linux delivers the signal to a worker.
    if (!pthread_equal(pthread_self(), mountThread)) {
        pthread_kill(mountThread, signal);
    } else {
        fuse_exit(activeMount);
    }
}

class MountSignals {
public:
    bool install(struct fuse* mount) {
        mountThread = pthread_self();
        activeMount = mount;
        struct sigaction action{};
        action.sa_handler = stopMount;
        // A stop signal can also arrive on a thread executing Go code.
        action.sa_flags = SA_ONSTACK;
        sigemptyset(&action.sa_mask);
        for (const int signal : stopSignals) {
            if (sigaction(signal, &action, &previous_[count_]) != 0) {
                return false;
            }
            ++count_;
        }
        return true;
    }

    ~MountSignals() {
        while (count_ != 0) {
            --count_;
            sigaction(stopSignals[count_], &previous_[count_], nullptr);
        }
    }

private:
    std::array<struct sigaction, stopSignals.size()> previous_{};
    size_t count_ = 0;
};

} // namespace

bool validateFuseMountPoint(const fs::path& source, const fs::path& requested, fs::path& mountPoint) {
    std::error_code error;
    const auto canonicalSource = fs::canonical(source, error);
    if (error) {
        std::cerr << "dezed: could not resolve the source zone\n";
        return false;
    }
    mountPoint = fs::canonical(requested, error);
    if (error || !fs::is_directory(mountPoint, error)) {
        std::cerr << "dezed: the mount point must be an existing directory\n";
        return false;
    }
    if (containsDirectory(canonicalSource, mountPoint, error) ||
        (!error && containsDirectory(mountPoint, canonicalSource, error))) {
        std::cerr << "dezed: the source zone and mount point must not overlap\n";
        return false;
    }
    if (error || !fs::is_empty(mountPoint, error)) {
        std::cerr << "dezed: the mount point must be an accessible, empty directory\n";
        return false;
    }
    return true;
}

bool createDefaultFuseMountPoint(const fs::path& source, fs::path& mountPoint) {
    const char* homeDirectory = std::getenv("HOME");
    std::error_code error;
    const auto homePath = homeDirectory == nullptr || *homeDirectory == '\0'
                            ? fs::path{} : fs::canonical(homeDirectory, error);
    if (homePath.empty() || error || !fs::is_directory(homePath, error)) {
        std::cerr << "dezed: could not resolve the home directory. Specify --mount DIR.\n";
        return false;
    }
    const auto canonicalSource = fs::canonical(source, error);
    if (error) {
        std::cerr << "dezed: could not resolve the source zone\n";
        return false;
    }
    if (containsDirectory(canonicalSource, homePath, error) || error) {
        std::cerr << "dezed: the default mount point must be outside the source zone. Specify --mount DIR.\n";
        return false;
    }

    const auto mountDirectory = homePath / "ZoneCentral Mounts";
    fs::create_directory(mountDirectory, error);
    if (error || !fs::is_directory(fs::symlink_status(mountDirectory, error))) {
        std::cerr << "dezed: could not use the ZoneCentral Mounts directory. Specify --mount DIR.\n";
        return false;
    }
    if (containsDirectory(canonicalSource, mountDirectory, error) || error) {
        std::cerr << "dezed: the default mount point must be outside the source zone. Specify --mount DIR.\n";
        return false;
    }
    auto mountName = canonicalSource.filename().native();
    if (mountName.starts_with('.')) {
        // Nautilus hides mounts under any dot-prefixed path component.
        mountName.front() = '_';
    }
    mountPoint = mountDirectory / mountName;
    if (!fs::create_directory(mountPoint, error) &&
        (error || !fs::is_directory(fs::symlink_status(mountPoint, error)))) {
        std::cerr << "dezed: could not create the default mount point. Specify --mount DIR.\n";
        return false;
    }
    return true;
}

int runFuseMount(zc_zone_handle zone, const fs::path& source, const fs::path& mountPoint) {
    fs::path checkedPoint;
    if (!validateFuseMountPoint(source, mountPoint, checkedPoint)) {
        return EXIT_FAILURE;
    }

    fuse_operations operations{};
    operations.getattr = getAttributes;
    operations.readdir = readDirectory;
    operations.open = openFile;
    operations.read = readFile;
    operations.release = releaseFile;

    char name[] = "dezed";
    char options[] = "-oro,default_permissions,fsname=dezed,subtype=dezed";
    char* arguments[] = {name, options, nullptr};
    fuse_args args = FUSE_ARGS_INIT(2, arguments);
    const std::unique_ptr<struct fuse, decltype(&fuse_destroy)> mount{
        fuse_new(&args, &operations, sizeof(operations), &zone), &fuse_destroy};
    fuse_opt_free_args(&args);
    if (!mount) {
        std::cerr << "dezed: could not initialize FUSE\n";
        return EXIT_FAILURE;
    }
    MountSignals signals;
    if (!signals.install(mount.get())) {
        std::cerr << "dezed: could not install mount signal handlers\n";
        return EXIT_FAILURE;
    }
    if (fuse_mount(mount.get(), checkedPoint.c_str()) != 0) {
        std::cerr << "dezed: could not mount the zone\n";
        return EXIT_FAILURE;
    }
    std::cout << "Mounted at " << checkedPoint << '\n' << std::flush;
    const int status = fuse_loop_mt(mount.get(), 0);
    fuse_unmount(mount.get());
    if (status != 0) {
        std::cerr << "dezed: FUSE mount stopped with an error\n";
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
