#include "fuse_mount.hpp"

#define FUSE_USE_VERSION 31
#include <fuse.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <climits>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <memory>
#include <poll.h>
#include <pthread.h>
#include <sys/statvfs.h>
#include <thread>
#include <unistd.h>
#include <utility>

namespace {

namespace fs = std::filesystem;

struct FuseMountContext {
    zc_zone_handle zone = 0;
    bool writable = false;
    fs::path sourceRoot;
};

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
    case ZC_ZONE_PROTECTED: return -EACCES;
    case ZC_ZONE_READ_ONLY: return -EROFS;
    case ZC_ZONE_EXISTS: return -EEXIST;
    case ZC_ZONE_NOT_EMPTY: return -ENOTEMPTY;
    case ZC_ZONE_NO_SPACE: return -ENOSPC;
    case ZC_ZONE_CROSS_EXCLUSION: return -EXDEV;
    case ZC_ZONE_CONFLICT: return -EIO;
    default: return -EIO;
    }
}

FuseMountContext& currentContext() {
    return *static_cast<FuseMountContext*>(fuse_get_context()->private_data);
}

const char* zonePath(const char* path) {
    return path[1] == '\0' ? "." : path + 1;
}

struct stat fileStat(const zc_zone_entry& entry, bool writable) {
    struct stat info{};
    if (entry.is_directory) {
        info.st_mode = S_IFDIR | (writable ? 0700 : 0500);
    } else {
        info.st_mode = S_IFREG | (writable ? 0600 : 0400);
    }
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

int translateOpenFlags(int posixFlags) {
    int flags = 0;
    const int acc = posixFlags & O_ACCMODE;
    if (acc == O_RDONLY || acc == O_RDWR) {
        flags |= ZC_ZONE_FILE_READ;
    }
    if (acc == O_WRONLY || acc == O_RDWR) {
        flags |= ZC_ZONE_FILE_WRITE;
    }
    if ((posixFlags & O_CREAT) != 0) {
        flags |= ZC_ZONE_FILE_CREATE;
    }
    if ((posixFlags & O_TRUNC) != 0) {
        flags |= ZC_ZONE_FILE_TRUNCATE;
    }
    if ((posixFlags & O_EXCL) != 0) {
        flags |= ZC_ZONE_FILE_EXCL;
    }
    return flags;
}

int getAttributes(const char* path, struct stat* info, fuse_file_info* file) {
    const auto& ctx = currentContext();
    zc_zone_entry entry{};
    int status;
    if (file != nullptr && file->fh != 0) {
        status = zc_zone_file_stat(ctx.zone, file->fh, &entry);
    } else {
        status = zc_zone_stat(ctx.zone, zonePath(path), &entry);
    }
    if (status == ZC_OK) {
        *info = fileStat(entry, ctx.writable);
    }
    return fuseError(status);
}

int openDirectory(const char* path, fuse_file_info* file) {
    zc_zone_dir dir = 0;
    const int st = zc_zone_dir_open(currentContext().zone, zonePath(path), &dir);
    if (st == ZC_OK) {
        file->fh = dir;
    }
    return fuseError(st);
}

int releaseDirectory(const char*, fuse_file_info* file) {
    return fuseError(zc_zone_dir_close(currentContext().zone, file->fh));
}

int readDirectory(const char* path, void* output, fuse_fill_dir_t fill, off_t offset,
                  fuse_file_info* file, fuse_readdir_flags) {
    if (offset < 0) {
        return -EINVAL;
    }
    const auto& ctx = currentContext();
    const auto zone = ctx.zone;
    constexpr auto flags = static_cast<fuse_fill_dir_flags>(0);
    if (offset == 0 && fill(output, ".", nullptr, 1, flags)) {
        return 0;
    }
    if (offset <= 1 && fill(output, "..", nullptr, 2, flags)) {
        return 0;
    }
    auto index = static_cast<size_t>(offset < 2 ? 0 : offset - 2);
    std::array<char, NAME_MAX + 1> name;
    zc_zone_entry entry{};
    const bool useSnapshot = (file != nullptr && file->fh != 0);
    const char* directory = zonePath(path);
    for (;; ++index) {
        const int result = useSnapshot
                               ? zc_zone_dir_read(zone, file->fh, index, name.data(), name.size(), &entry)
                               : zc_zone_readdir(zone, directory, index, name.data(), name.size(), &entry);
        if (result == ZC_ZONE_END) {
            return 0;
        }
        if (result != ZC_OK) {
            return fuseError(result);
        }
        if (index > static_cast<uint64_t>(std::numeric_limits<off_t>::max()) - 3) {
            return -EOVERFLOW;
        }
        const auto info = fileStat(entry, ctx.writable);
        if (fill(output, name.data(), &info, static_cast<off_t>(index + uint64_t{3}), flags)) {
            return 0;
        }
    }
}

int openFile(const char* path, fuse_file_info* file) {
    const auto& ctx = currentContext();
    const int flags = translateOpenFlags(file->flags);
    if (!ctx.writable && (flags & (ZC_ZONE_FILE_WRITE | ZC_ZONE_FILE_CREATE | ZC_ZONE_FILE_TRUNCATE)) != 0) {
        return -EROFS;
    }
    return fuseError(zc_zone_file_open_flags(ctx.zone, zonePath(path), flags, &file->fh));
}

int createFile(const char* path, mode_t, fuse_file_info* file) {
    const auto& ctx = currentContext();
    if (!ctx.writable) {
        return -EROFS;
    }
    const int flags = translateOpenFlags(file->flags) | ZC_ZONE_FILE_CREATE | ZC_ZONE_FILE_WRITE | ZC_ZONE_FILE_READ;
    return fuseError(zc_zone_file_open_flags(ctx.zone, zonePath(path), flags, &file->fh));
}

int readFile(const char*, char* output, size_t size, off_t offset, fuse_file_info* file) {
    if (size > INT_MAX) {
        return -EOVERFLOW;
    }
    size_t count = 0;
    const int status = zc_zone_read(currentContext().zone, file->fh, offset, output, size, &count);
    return status == ZC_OK ? static_cast<int>(count) : fuseError(status);
}

int writeFile(const char*, const char* input, size_t size, off_t offset, fuse_file_info* file) {
    const auto& ctx = currentContext();
    if (!ctx.writable) {
        return -EROFS;
    }
    if (size > INT_MAX) {
        return -EOVERFLOW;
    }
    size_t written = 0;
    const int status = zc_zone_write(ctx.zone, file->fh, offset, input, size, &written);
    return status == ZC_OK ? static_cast<int>(written) : fuseError(status);
}

int truncateFile(const char* path, off_t size, fuse_file_info* file) {
    const auto& ctx = currentContext();
    if (!ctx.writable) {
        return -EROFS;
    }
    if (file != nullptr && file->fh != 0) {
        return fuseError(zc_zone_file_truncate(ctx.zone, file->fh, size));
    }
    return fuseError(zc_zone_truncate(ctx.zone, zonePath(path), size));
}

int flushFile(const char*, fuse_file_info* file) {
    const auto& ctx = currentContext();
    if (!ctx.writable) {
        return 0;
    }
    return fuseError(zc_zone_file_flush(ctx.zone, file->fh));
}

int fsyncFile(const char*, int, fuse_file_info* file) {
    const auto& ctx = currentContext();
    if (!ctx.writable) {
        return 0;
    }
    return fuseError(zc_zone_file_sync(ctx.zone, file->fh));
}

int releaseFile(const char*, fuse_file_info* file) {
    return fuseError(zc_zone_file_close(currentContext().zone, file->fh));
}

int makeDirectory(const char* path, mode_t) {
    const auto& ctx = currentContext();
    if (!ctx.writable) {
        return -EROFS;
    }
    return fuseError(zc_zone_mkdir(ctx.zone, zonePath(path)));
}

int unlinkFile(const char* path) {
    const auto& ctx = currentContext();
    if (!ctx.writable) {
        return -EROFS;
    }
    return fuseError(zc_zone_unlink(ctx.zone, zonePath(path)));
}

int removeDirectory(const char* path) {
    const auto& ctx = currentContext();
    if (!ctx.writable) {
        return -EROFS;
    }
    return fuseError(zc_zone_rmdir(ctx.zone, zonePath(path)));
}

int renamePath(const char* oldPath, const char* newPath, unsigned int flags) {
    const auto& ctx = currentContext();
    if (!ctx.writable) {
        return -EROFS;
    }
    int zcFlags = 0;
#ifdef RENAME_NOREPLACE
    if ((flags & RENAME_NOREPLACE) != 0) {
        zcFlags |= ZC_ZONE_RENAME_NOREPLACE;
    }
    if ((flags & ~static_cast<unsigned int>(RENAME_NOREPLACE)) != 0) {
        return -EINVAL;
    }
#else
    if (flags != 0) {
        return -EINVAL;
    }
#endif
    return fuseError(zc_zone_rename(ctx.zone, zonePath(oldPath), zonePath(newPath), zcFlags));
}

int updateTimes(const char* path, const struct timespec tv[2], fuse_file_info*) {
    const auto& ctx = currentContext();
    if (!ctx.writable) {
        return -EROFS;
    }
    if (tv == nullptr) {
        return 0;
    }
    const auto& mtime = tv[1];
    if (mtime.tv_nsec == UTIME_OMIT) {
        return 0;
    }
    struct timespec effective = mtime;
    if (effective.tv_nsec == UTIME_NOW) {
        clock_gettime(CLOCK_REALTIME, &effective);
    }
    return fuseError(zc_zone_set_times(ctx.zone, zonePath(path),
                                       static_cast<int64_t>(effective.tv_sec),
                                       static_cast<int32_t>(effective.tv_nsec)));
}

int changeMode(const char*, mode_t, fuse_file_info*) {
    return currentContext().writable ? 0 : -EROFS;
}

int changeOwner(const char*, uid_t uid, gid_t gid, fuse_file_info*) {
    if (!currentContext().writable) {
        return -EROFS;
    }
    if ((uid != static_cast<uid_t>(-1) && uid != getuid()) ||
        (gid != static_cast<gid_t>(-1) && gid != getgid())) {
        return -EPERM;
    }
    return 0;
}

int statFilesystem(const char*, struct statvfs* stbuf) {
    const auto& ctx = currentContext();
    if (statvfs(ctx.sourceRoot.c_str(), stbuf) != 0) {
        return -errno;
    }
    if (!ctx.writable) {
        stbuf->f_flag |= ST_RDONLY;
    }
    return 0;
}

constexpr std::array stopSignals{SIGINT, SIGTERM, SIGHUP};
pthread_t mountThread;
struct fuse* activeMount = nullptr;

void stopMount(int signal) {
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

std::string sanitizeMountLabel(std::string_view raw, const fs::path& source) {
    std::string name(raw);
    if (name.empty()) {
        name = source.filename().string();
    }
    for (char& ch : name) {
        if (ch == '/' || ch == '\\' || ch == '\0' || static_cast<unsigned char>(ch) < 0x20) {
            ch = '_';
        }
    }
    if (name.empty() || name == "." || name == "..") {
        name = "ZoneCentral";
    }
    if (name.front() == '.') {
        name.front() = '_';
    }
    return name;
}

} // namespace

bool allocateDaemonFuseMountPoint(const fs::path& source,
                                  const std::string& label,
                                  bool readOnlyMedia,
                                  fs::path& mountPoint,
                                  bool& createdByUs) {
    createdByUs = false;
    const char* homeDirectory = std::getenv("HOME");
    std::error_code error;
    const auto homePath = homeDirectory == nullptr || *homeDirectory == '\0'
                              ? fs::path{}
                              : fs::canonical(homeDirectory, error);
    if (homePath.empty() || error || !fs::is_directory(homePath, error)) {
        std::cerr << "dezed: could not resolve the home directory\n";
        return false;
    }
    const auto canonicalSource = fs::canonical(source, error);
    if (error) {
        std::cerr << "dezed: could not resolve the source zone\n";
        return false;
    }
    if (containsDirectory(canonicalSource, homePath, error) || error) {
        std::cerr << "dezed: the default mount point must be outside the source zone\n";
        return false;
    }

    const auto mountDirectory = homePath / "ZoneCentral Mounts";
    fs::create_directory(mountDirectory, error);
    if (error || !fs::is_directory(fs::symlink_status(mountDirectory, error))) {
        std::cerr << "dezed: could not use the ZoneCentral Mounts directory\n";
        return false;
    }
    if (containsDirectory(canonicalSource, mountDirectory, error) || error) {
        std::cerr << "dezed: the default mount point must be outside the source zone\n";
        return false;
    }

    std::string baseName = "dezed " + sanitizeMountLabel(label, canonicalSource);
    if (readOnlyMedia) {
        baseName += " (Read-Only)";
    }
    for (unsigned attempt = 1; attempt <= 256; ++attempt) {
        const std::string candidateName = attempt == 1
                                              ? baseName
                                              : baseName + " (" + std::to_string(attempt) + ")";
        const fs::path candidate = mountDirectory / candidateName;
        std::error_code mkdirErr;
        if (fs::create_directory(candidate, mkdirErr)) {
            mountPoint = candidate;
            createdByUs = true;
            return true;
        }
        if (mkdirErr && mkdirErr != std::errc::file_exists) {
            std::cerr << "dezed: could not create mount point directory\n";
            return false;
        }
    }
    std::cerr << "dezed: too many conflicting mount directories\n";
    return false;
}

void cleanupOwnedFuseMountPoint(const fs::path& mountPoint, bool createdByUs) {
    if (!createdByUs || mountPoint.empty()) {
        return;
    }
    ::rmdir(mountPoint.c_str());
}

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

int runFuseMountWithOptions(zc_zone_handle zone, const fs::path& source,
                            const fs::path& mountPoint, const FuseMountOptions& options) {
    fs::path checkedPoint;
    if (!validateFuseMountPoint(source, mountPoint, checkedPoint)) {
        return EXIT_FAILURE;
    }

    int zoneWritable = 0;
    (void)zc_zone_is_writable(zone, &zoneWritable);
    const bool writable = options.writable && zoneWritable != 0;

    FuseMountContext context{zone, writable, fs::canonical(source)};

    fuse_operations operations{};
    operations.getattr = getAttributes;
    operations.opendir = openDirectory;
    operations.readdir = readDirectory;
    operations.releasedir = releaseDirectory;
    operations.open = openFile;
    operations.read = readFile;
    operations.release = releaseFile;
    operations.statfs = statFilesystem;
    if (writable) {
        operations.create = createFile;
        operations.write = writeFile;
        operations.truncate = truncateFile;
        operations.flush = flushFile;
        operations.fsync = fsyncFile;
        operations.mkdir = makeDirectory;
        operations.unlink = unlinkFile;
        operations.rmdir = removeDirectory;
        operations.rename = renamePath;
        operations.utimens = updateTimes;
        operations.chmod = changeMode;
        operations.chown = changeOwner;
    }

    char name[] = "dezed";
    std::string optStr = writable
                             ? "-orw,default_permissions,fsname=dezed,subtype=dezed"
                             : "-oro,default_permissions,fsname=dezed,subtype=dezed";
    char* arguments[] = {name, optStr.data(), nullptr};
    fuse_args args = FUSE_ARGS_INIT(2, arguments);
    const std::unique_ptr<struct fuse, decltype(&fuse_destroy)> mount{
        fuse_new(&args, &operations, sizeof(operations), &context), &fuse_destroy};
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
    if (options.onReady) {
        options.onReady(checkedPoint);
    } else {
        std::cout << "Mounted at " << checkedPoint << '\n' << std::flush;
    }

    std::atomic<bool> loopDone{false};
    std::thread stopWatcher;
    if (options.stopFd >= 0) {
        stopWatcher = std::thread([&] {
            pollfd pfd{options.stopFd, POLLIN, 0};
            while (!loopDone.load()) {
                const int rc = poll(&pfd, 1, 100);
                if (rc > 0) {
                    fuse_exit(mount.get());
                    pthread_kill(mountThread, SIGTERM);
                    break;
                }
            }
        });
    }

    const int status = fuse_loop_mt(mount.get(), 0);
    loopDone.store(true);
    if (stopWatcher.joinable()) {
        stopWatcher.join();
    }
    if (writable) {
        (void)zc_zone_sync(zone);
    }
    fuse_unmount(mount.get());
    if (status != 0) {
        std::cerr << "dezed: FUSE mount stopped with an error\n";
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

int runFuseMount(zc_zone_handle zone, const fs::path& source, const fs::path& mountPoint) {
    return runFuseMountWithOptions(zone, source, mountPoint, FuseMountOptions{});
}
