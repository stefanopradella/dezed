#include "gio_monitor.hpp"

#include <gio/gio.h>
#include <glib-unix.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <sys/statvfs.h>
#include <unistd.h>

namespace dezed::daemon {
namespace {

namespace fs = std::filesystem;

struct MountInfoEntry {
    std::string mountPoint;
    std::string fsType;
    std::string source;
};

std::string unescapeMountInfo(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 3 < raw.size() &&
            raw[i + 1] >= '0' && raw[i + 1] <= '7' &&
            raw[i + 2] >= '0' && raw[i + 2] <= '7' &&
            raw[i + 3] >= '0' && raw[i + 3] <= '7') {
            const char ch = static_cast<char>(((raw[i + 1] - '0') << 6) |
                                              ((raw[i + 2] - '0') << 3) |
                                              (raw[i + 3] - '0'));
            out.push_back(ch);
            i += 3;
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

bool findMountInfo(const fs::path& mountRoot, MountInfoEntry& result) {
    std::ifstream in("/proc/self/mountinfo");
    if (!in) {
        return false;
    }
    std::error_code ec;
    fs::path resolved = fs::weakly_canonical(mountRoot, ec);
    std::string target = (ec ? mountRoot.lexically_normal() : resolved).generic_string();
    while (target.size() > 1 && target.back() == '/') {
        target.pop_back();
    }
    std::string line;
    std::size_t bestLen = 0;
    bool found = false;
    while (std::getline(in, line)) {
        const auto sep = line.find(" - ");
        if (sep == std::string::npos) {
            continue;
        }
        std::istringstream left(line.substr(0, sep));
        std::string id, parentId, majmin, root, mp;
        if (!(left >> id >> parentId >> majmin >> root >> mp)) {
            continue;
        }
        mp = unescapeMountInfo(mp);
        std::istringstream right(line.substr(sep + 3));
        std::string fsType, source;
        if (!(right >> fsType >> source)) {
            continue;
        }
        if (mp == target && mp.size() >= bestLen) {
            bestLen = mp.size();
            result = {mp, fsType, unescapeMountInfo(source)};
            found = true;
        }
    }
    return found;
}

bool sysfsDeviceIsUsb(const std::string& devPath) {
    if (!devPath.starts_with("/dev/")) {
        return false;
    }
    std::error_code ec;
    const fs::path resolvedDev = fs::canonical(devPath, ec);
    if (ec) {
        return false;
    }
    const std::string base = resolvedDev.filename().string();
    const fs::path sysBlock = fs::path("/sys/class/block") / base;
    const fs::path realSys = fs::canonical(sysBlock, ec);
    if (ec) {
        return false;
    }
    return realSys.generic_string().find("/usb") != std::string::npos;
}

fs::path homeMountsDir() {
    const char* home = std::getenv("HOME");
    if (home == nullptr || *home == '\0') {
        return {};
    }
    return fs::path(home) / "ZoneCentral Mounts";
}

VolumeDescriptor buildDescriptor(GMount* mount, const std::string& volumeId, std::uint64_t generation) {
    VolumeDescriptor desc;
    desc.volumeId = volumeId;
    desc.generation = generation;

    if (GFile* root = g_mount_get_root(mount)) {
        if (char* path = g_file_get_path(root)) {
            desc.mountRoot = path;
            g_free(path);
        }
        g_object_unref(root);
    }
    if (char* name = g_mount_get_name(mount)) {
        desc.label = name;
        g_free(name);
    }
    if (!desc.mountRoot.empty() && !isOwnDezedMountPath(desc.mountRoot)) {
        std::string dev;
        desc.isUsb = isUsbMountPath(desc.mountRoot, dev);
        desc.isWritable = isMountWritable(desc.mountRoot);
    }
    return desc;
}

std::string mountUuid(GMount* mount) {
    std::string id;
    if (char* uuid = g_mount_get_uuid(mount)) {
        id = uuid;
        g_free(uuid);
    }
    if (id.empty()) {
        if (GVolume* vol = g_mount_get_volume(mount)) {
            if (char* uuid = g_volume_get_uuid(vol)) {
                id = uuid;
                g_free(uuid);
            }
            if (id.empty()) {
                if (char* dev = g_volume_get_identifier(vol, G_VOLUME_IDENTIFIER_KIND_UNIX_DEVICE)) {
                    id = dev;
                    g_free(dev);
                }
            }
            g_object_unref(vol);
        }
    }
    return id;
}

std::string mountRootString(GMount* mount) {
    std::string rootPath;
    if (GFile* root = g_mount_get_root(mount)) {
        if (char* path = g_file_get_path(root)) {
            rootPath = path;
            g_free(path);
        }
        g_object_unref(root);
    }
    return rootPath;
}

gboolean onWakeupFd(gint, GIOCondition, gpointer userData) {
    auto* loop = static_cast<GMainLoop*>(userData);
    g_main_loop_quit(loop);
    return G_SOURCE_REMOVE;
}

struct SignalContext {
    GioVolumeMonitor* self = nullptr;
    VolumeMonitor::EventCallback callback;
};

} // namespace

bool isOwnDezedMountPath(const fs::path& mountRoot) {
    MountInfoEntry info;
    if (findMountInfo(mountRoot, info)) {
        if (info.fsType == "fuse.dezed" || info.source == "dezed") {
            return true;
        }
    }
    const auto ownBase = homeMountsDir();
    if (!ownBase.empty()) {
        const auto normRoot = mountRoot.lexically_normal().generic_string();
        const auto normBase = ownBase.lexically_normal().generic_string();
        if (normRoot == normBase || normRoot.starts_with(normBase + "/")) {
            return true;
        }
    }
    return false;
}

bool isUsbMountPath(const fs::path& mountRoot, std::string& resolvedDevice) {
    resolvedDevice.clear();
    MountInfoEntry info;
    if (!findMountInfo(mountRoot, info)) {
        return false;
    }
    if (info.fsType == "fuse.dezed" || info.source == "dezed") {
        return false;
    }
    resolvedDevice = info.source;
    return sysfsDeviceIsUsb(info.source);
}

bool isMountWritable(const fs::path& mountRoot) {
    struct statvfs st{};
    if (statvfs(mountRoot.c_str(), &st) != 0) {
        return false;
    }
    if ((st.f_flag & ST_RDONLY) != 0) {
        return false;
    }
    return ::access(mountRoot.c_str(), W_OK) == 0;
}

GioVolumeMonitor::GioVolumeMonitor() = default;

GioVolumeMonitor::~GioVolumeMonitor() {
    stop();
}

std::string GioVolumeMonitor::nextVolumeIdForMount(const std::string& uuid, const std::string& root,
                                                   std::uint64_t& generation, bool isArrival) {
    std::lock_guard lock(mutex_);
    std::string id = uuid.empty() ? ("mount:" + root) : ("uuid:" + uuid);
    if (isArrival) {
        generation = ++idGeneration_[id];
        rootToId_[root] = id;
    } else {
        if (const auto it = rootToId_.find(root); it != rootToId_.end()) {
            id = it->second;
        }
        auto& gen = idGeneration_[id];
        if (gen == 0) {
            gen = 1;
        }
        generation = gen;
    }
    return id;
}

std::vector<VolumeDescriptor> GioVolumeMonitor::enumerateInitial() {
    std::vector<VolumeDescriptor> result;
    GVolumeMonitor* monitor = g_volume_monitor_get();
    if (!monitor) {
        return result;
    }
    GList* mounts = g_volume_monitor_get_mounts(monitor);
    for (GList* item = mounts; item != nullptr; item = item->next) {
        auto* mount = static_cast<GMount*>(item->data);
        const std::string root = mountRootString(mount);
        if (root.empty()) {
            continue;
        }
        std::uint64_t gen = 0;
        const std::string id = nextVolumeIdForMount(mountUuid(mount), root, gen, true);
        VolumeDescriptor desc = buildDescriptor(mount, id, gen);
        if (desc.isUsb && !isOwnDezedMountPath(desc.mountRoot)) {
            result.push_back(std::move(desc));
        }
    }
    g_list_free_full(mounts, g_object_unref);
    g_object_unref(monitor);
    return result;
}

bool GioVolumeMonitor::start(EventCallback onEvent) {
    if (running_.exchange(true)) {
        return true;
    }
    onEvent_ = std::move(onEvent);
    if (pipe2(wakeupPipe_, O_CLOEXEC | O_NONBLOCK) != 0) {
        running_.store(false);
        return false;
    }

    loopThread_ = std::thread([this] {
        // GVolumeMonitor (GProxyVolumeMonitorUDisks2) dispatches its D-Bus signals
        // on the global default GMainContext (nullptr).
        GMainLoop* loop = g_main_loop_new(nullptr, FALSE);
        {
            std::lock_guard lock(mutex_);
            loop_ = loop;
        }

        GSource* wakeSource = g_unix_fd_source_new(wakeupPipe_[0], G_IO_IN);
        g_source_set_callback(wakeSource, G_SOURCE_FUNC(onWakeupFd), loop, nullptr);
        g_source_attach(wakeSource, nullptr);
        g_source_unref(wakeSource);

        GVolumeMonitor* monitor = g_volume_monitor_get();
        SignalContext sigCtx{this, onEvent_};

        const auto handleAdded = +[](GVolumeMonitor*, GMount* mount, gpointer userData) {
            auto* ctx = static_cast<SignalContext*>(userData);
            const std::string root = mountRootString(mount);
            if (root.empty()) {
                return;
            }
            std::uint64_t gen = 0;
            const std::string id = ctx->self->nextVolumeIdForMount(mountUuid(mount), root, gen, true);
            VolumeDescriptor desc = buildDescriptor(mount, id, gen);
            if (desc.isUsb && !isOwnDezedMountPath(desc.mountRoot) && ctx->callback) {
                ctx->callback(VolumeEvent{VolumeEventKind::arrived, std::move(desc)});
            }
        };
        const auto handleChanged = +[](GVolumeMonitor*, GMount* mount, gpointer userData) {
            auto* ctx = static_cast<SignalContext*>(userData);
            const std::string root = mountRootString(mount);
            if (root.empty()) {
                return;
            }
            std::uint64_t gen = 0;
            const std::string id = ctx->self->nextVolumeIdForMount(mountUuid(mount), root, gen, false);
            VolumeDescriptor desc = buildDescriptor(mount, id, gen);
            if (desc.isUsb && !isOwnDezedMountPath(desc.mountRoot) && ctx->callback) {
                ctx->callback(VolumeEvent{VolumeEventKind::changed, std::move(desc)});
            }
        };
        const auto handleRemoved = +[](GVolumeMonitor*, GMount* mount, gpointer userData) {
            auto* ctx = static_cast<SignalContext*>(userData);
            const std::string root = mountRootString(mount);
            if (root.empty()) {
                return;
            }
            std::uint64_t gen = 0;
            const std::string id = ctx->self->nextVolumeIdForMount(mountUuid(mount), root, gen, false);
            {
                std::lock_guard lock(ctx->self->mutex_);
                ctx->self->rootToId_.erase(root);
            }
            if (ctx->callback) {
                VolumeDescriptor desc;
                desc.volumeId = id;
                desc.generation = gen;
                desc.mountRoot = root;
                desc.isUsb = true;
                ctx->callback(VolumeEvent{VolumeEventKind::removed, std::move(desc)});
            }
        };

        const gulong idAdd = g_signal_connect(monitor, "mount-added", G_CALLBACK(handleAdded), &sigCtx);
        const gulong idChg = g_signal_connect(monitor, "mount-changed", G_CALLBACK(handleChanged), &sigCtx);
        const gulong idRem = g_signal_connect(monitor, "mount-removed", G_CALLBACK(handleRemoved), &sigCtx);

        g_main_loop_run(loop);

        g_signal_handler_disconnect(monitor, idAdd);
        g_signal_handler_disconnect(monitor, idChg);
        g_signal_handler_disconnect(monitor, idRem);
        g_object_unref(monitor);
        {
            std::lock_guard lock(mutex_);
            loop_ = nullptr;
        }
        g_main_loop_unref(loop);
    });
    return true;
}

void GioVolumeMonitor::stop() {
    if (!running_.exchange(false)) {
        return;
    }
    if (wakeupPipe_[1] >= 0) {
        const char b = 1;
        const auto ignored = ::write(wakeupPipe_[1], &b, 1);
        (void)ignored;
    }
    if (loopThread_.joinable()) {
        loopThread_.join();
    }
    for (int& fd : wakeupPipe_) {
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
    }
}

} // namespace dezed::daemon
