#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <sddl.h>

#include "drive_letter.hpp"
#include "winfsp_mount.hpp"

#include <array>
#include <climits>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#ifdef DEZED_WINFSP
#include <winfsp/winfsp.h>
#endif

namespace dezed::fs {
namespace {

std::wstring queryWinFspDllPath() {
    static constexpr const wchar_t* kRegPaths[] = {
        L"SOFTWARE\\WinFsp",
        L"SOFTWARE\\WOW6432Node\\WinFsp",
    };
    for (const wchar_t* subkey : kRegPaths) {
        HKEY key = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &key) != ERROR_SUCCESS) {
            continue;
        }
        wchar_t installDir[MAX_PATH]{};
        DWORD size = sizeof(installDir);
        DWORD type = 0;
        const LONG rc = RegQueryValueExW(key, L"InstallDir", nullptr, &type,
                                         reinterpret_cast<LPBYTE>(installDir), &size);
        RegCloseKey(key);
        if (rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
            std::filesystem::path dll = std::filesystem::path(installDir) / L"bin" / L"winfsp-x64.dll";
            if (std::filesystem::exists(dll)) {
                return dll.wstring();
            }
        }
    }
    return L"winfsp-x64.dll";
}

#ifdef DEZED_WINFSP
std::string wideToUtf8Path(PWSTR widePath) {
    if (!widePath || widePath[0] == L'\0') {
        return ".";
    }
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, widePath, -1,
                                         nullptr, 0, nullptr, nullptr);
    if (size <= 1) {
        return ".";
    }
    std::string utf8(static_cast<std::size_t>(size), '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, widePath, -1,
                             utf8.data(), size, nullptr, nullptr)) {
        return ".";
    }
    utf8.pop_back();
    for (char& ch : utf8) {
        if (ch == '\\') {
            ch = '/';
        }
    }
    while (!utf8.empty() && utf8.front() == '/') {
        utf8.erase(utf8.begin());
    }
    return utf8.empty() ? "." : utf8;
}

std::wstring utf8ToWide(std::string_view text) {
    if (text.empty()) {
        return {};
    }
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                         nullptr, 0);
    if (size <= 0) {
        return {};
    }
    std::wstring out(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size);
    return out;
}

NTSTATUS mapZoneStatus(int status) {
    switch (status) {
    case ZC_OK: return STATUS_SUCCESS;
    case ZC_INVALID_ARGUMENT: return STATUS_INVALID_PARAMETER;
    case ZC_ZONE_NOT_FOUND: return STATUS_OBJECT_NAME_NOT_FOUND;
    case ZC_ZONE_NOT_DIRECTORY: return STATUS_NOT_A_DIRECTORY;
    case ZC_ZONE_IS_DIRECTORY: return STATUS_FILE_IS_A_DIRECTORY;
    case ZC_ZONE_END: return STATUS_NO_MORE_FILES;
    case ZC_ZONE_STALE: return STATUS_FILE_DELETED;
    case ZC_ZONE_BAD_HANDLE: return STATUS_INVALID_HANDLE;
    case ZC_ZONE_NAME_TOO_LONG: return STATUS_NAME_TOO_LONG;
    case ZC_ZONE_ACCESS_DENIED: return STATUS_ACCESS_DENIED;
    case ZC_ZONE_READ_ONLY: return STATUS_MEDIA_WRITE_PROTECTED;
    case ZC_ZONE_EXISTS: return STATUS_OBJECT_NAME_COLLISION;
    case ZC_ZONE_NOT_EMPTY: return STATUS_DIRECTORY_NOT_EMPTY;
    case ZC_ZONE_NO_SPACE: return STATUS_DISK_FULL;
    case ZC_ZONE_CONFLICT: return STATUS_FILE_INVALID;
    case ZC_ZONE_CROSS_EXCLUSION: return STATUS_NOT_SAME_DEVICE;
    case ZC_ZONE_PROTECTED: return STATUS_ACCESS_DENIED;
    default: return STATUS_UNEXPECTED_IO_ERROR;
    }
}

UINT64 unixToFileTime(INT64 seconds, INT32 nanos) {
    constexpr UINT64 kEpochDiff = 11644473600ULL;
    return (static_cast<UINT64>(seconds) + kEpochDiff) * 10000000ULL +
           static_cast<UINT64>(nanos) / 100ULL;
}

void fillFileInfo(const zc_zone_entry& entry, FSP_FSCTL_FILE_INFO* info) {
    std::memset(info, 0, sizeof(*info));
    info->FileAttributes = entry.is_directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    info->FileSize = entry.is_directory ? 0 : static_cast<UINT64>(entry.size);
    info->AllocationSize = (info->FileSize + 4095ULL) & ~4095ULL;
    const UINT64 ts = unixToFileTime(entry.modified_seconds, entry.modified_nanoseconds);
    info->CreationTime = ts;
    info->LastAccessTime = ts;
    info->LastWriteTime = ts;
    info->ChangeTime = ts;
    info->HardLinks = static_cast<UINT32>(entry.link_count ? entry.link_count : 1);
}

struct WinFspContext {
    zc_zone_handle zone = 0;
    bool writable = false;
    std::wstring label;
    decltype(&FspFileSystemAddDirInfo) addDirInfo = nullptr;
    PSECURITY_DESCRIPTOR security = nullptr;
};

struct OpenNode {
    bool isDir = false;
    zc_zone_file file = 0;
    zc_zone_dir dir = 0;
    std::string path;
    bool deleteOnClose = false;
};

WinFspContext* ctxOf(FSP_FILE_SYSTEM* fs) {
    return static_cast<WinFspContext*>(fs->UserContext);
}

NTSTATUS getVolumeInfo(FSP_FILE_SYSTEM* fs, FSP_FSCTL_VOLUME_INFO* info) {
    auto* ctx = ctxOf(fs);
    std::memset(info, 0, sizeof(*info));
    info->TotalSize = 1024ULL * 1024ULL * 1024ULL;
    info->FreeSize = ctx->writable ? 512ULL * 1024ULL * 1024ULL : 0;
    const std::size_t maxChars = (sizeof(info->VolumeLabel) / sizeof(WCHAR)) - 1;
    const std::size_t copyLen = std::min(ctx->label.size(), maxChars);
    std::memcpy(info->VolumeLabel, ctx->label.data(), copyLen * sizeof(WCHAR));
    info->VolumeLabelLength = static_cast<UINT16>(copyLen * sizeof(WCHAR));
    return STATUS_SUCCESS;
}

NTSTATUS getSecurity(FSP_FILE_SYSTEM* fs, PVOID, PSECURITY_DESCRIPTOR security,
                     SIZE_T* size) {
    if (!size) {
        return STATUS_SUCCESS;
    }
    const SIZE_T required = GetSecurityDescriptorLength(ctxOf(fs)->security);
    const SIZE_T capacity = *size;
    *size = required;
    if (capacity < required) {
        return STATUS_BUFFER_OVERFLOW;
    }
    if (security) {
        std::memcpy(security, ctxOf(fs)->security, required);
    }
    return STATUS_SUCCESS;
}

NTSTATUS getSecurityByName(FSP_FILE_SYSTEM* fs, PWSTR fileName, PUINT32 attributes,
                           PSECURITY_DESCRIPTOR security, SIZE_T* size) {
    zc_zone_entry entry{};
    const std::string path = wideToUtf8Path(fileName);
    const int st = zc_zone_stat(ctxOf(fs)->zone, path.c_str(), &entry);
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    if (attributes) {
        *attributes = entry.is_directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    }
    return getSecurity(fs, nullptr, security, size);
}

NTSTATUS openNode(FSP_FILE_SYSTEM* fs, PWSTR fileName, UINT32, UINT32,
                  PVOID* outCtx, FSP_FSCTL_FILE_INFO* info) {
    auto* ctx = ctxOf(fs);
    const std::string path = wideToUtf8Path(fileName);
    zc_zone_entry entry{};
    int st = zc_zone_stat(ctx->zone, path.c_str(), &entry);
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    auto* node = new OpenNode();
    node->isDir = entry.is_directory != 0;
    node->path = path;
    if (node->isDir) {
        st = zc_zone_dir_open(ctx->zone, path.c_str(), &node->dir);
    } else {
        const int flags = ctx->writable ? (ZC_ZONE_FILE_READ | ZC_ZONE_FILE_WRITE) : ZC_ZONE_FILE_READ;
        st = zc_zone_file_open_flags(ctx->zone, path.c_str(), flags, &node->file);
    }
    if (st != ZC_OK) {
        delete node;
        return mapZoneStatus(st);
    }
    fillFileInfo(entry, info);
    *outCtx = node;
    return STATUS_SUCCESS;
}

NTSTATUS createNode(FSP_FILE_SYSTEM* fs, PWSTR fileName, UINT32 createOptions, UINT32,
                    UINT32, PSECURITY_DESCRIPTOR, UINT64, PVOID* outCtx,
                    FSP_FSCTL_FILE_INFO* info) {
    auto* ctx = ctxOf(fs);
    if (!ctx->writable) {
        return STATUS_MEDIA_WRITE_PROTECTED;
    }
    const std::string path = wideToUtf8Path(fileName);
    if ((createOptions & FILE_DIRECTORY_FILE) != 0) {
        const int st = zc_zone_mkdir(ctx->zone, path.c_str());
        if (st != ZC_OK) {
            return mapZoneStatus(st);
        }
        return openNode(fs, fileName, createOptions, 0, outCtx, info);
    }
    zc_zone_file file = 0;
    const int st = zc_zone_file_open_flags(
        ctx->zone, path.c_str(),
        ZC_ZONE_FILE_READ | ZC_ZONE_FILE_WRITE | ZC_ZONE_FILE_CREATE | ZC_ZONE_FILE_EXCL,
        &file);
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    zc_zone_entry entry{};
    (void)zc_zone_file_stat(ctx->zone, file, &entry);
    auto* node = new OpenNode();
    node->isDir = false;
    node->file = file;
    node->path = path;
    fillFileInfo(entry, info);
    *outCtx = node;
    return STATUS_SUCCESS;
}

VOID closeNode(FSP_FILE_SYSTEM* fs, PVOID nodeCtx) {
    auto* ctx = ctxOf(fs);
    auto* node = static_cast<OpenNode*>(nodeCtx);
    if (!node) {
        return;
    }
    if (node->isDir && node->dir != 0) {
        zc_zone_dir_close(ctx->zone, node->dir);
    } else if (!node->isDir && node->file != 0) {
        zc_zone_file_close(ctx->zone, node->file);
    }
    delete node;
}

NTSTATUS readNode(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, PVOID buffer, UINT64 offset,
                  ULONG length, PULONG bytesRead) {
    auto* node = static_cast<OpenNode*>(nodeCtx);
    std::size_t count = 0;
    const int st = zc_zone_read(ctxOf(fs)->zone, node->file, static_cast<int64_t>(offset),
                                buffer, length, &count);
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    *bytesRead = static_cast<ULONG>(count);
    return count == 0 && length != 0 ? STATUS_END_OF_FILE : STATUS_SUCCESS;
}

NTSTATUS writeNode(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, PVOID buffer, UINT64 offset,
                   ULONG length, BOOLEAN writeToEnd, BOOLEAN constrainedIo,
                   PULONG bytesWritten, FSP_FSCTL_FILE_INFO* info) {
    auto* ctx = ctxOf(fs);
    if (!ctx->writable) {
        return STATUS_MEDIA_WRITE_PROTECTED;
    }
    auto* node = static_cast<OpenNode*>(nodeCtx);
    int64_t targetOffset = static_cast<int64_t>(offset);
    if (writeToEnd || constrainedIo) {
        zc_zone_entry cur{};
        if (zc_zone_file_stat(ctx->zone, node->file, &cur) == ZC_OK && writeToEnd) {
            targetOffset = cur.size;
        }
    }
    std::size_t written = 0;
    const int st = zc_zone_write(ctx->zone, node->file, targetOffset, buffer, length, &written);
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    *bytesWritten = static_cast<ULONG>(written);
    zc_zone_entry entry{};
    if (zc_zone_file_stat(ctx->zone, node->file, &entry) == ZC_OK) {
        fillFileInfo(entry, info);
    }
    return STATUS_SUCCESS;
}

NTSTATUS flushNode(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, FSP_FSCTL_FILE_INFO* info) {
    auto* ctx = ctxOf(fs);
    if (!nodeCtx) {
        return mapZoneStatus(zc_zone_sync(ctx->zone));
    }
    auto* node = static_cast<OpenNode*>(nodeCtx);
    if (node->isDir) {
        return STATUS_SUCCESS;
    }
    const int st = zc_zone_file_sync(ctx->zone, node->file);
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    zc_zone_entry entry{};
    if (zc_zone_file_stat(ctx->zone, node->file, &entry) == ZC_OK) {
        fillFileInfo(entry, info);
    }
    return STATUS_SUCCESS;
}

NTSTATUS getFileInfo(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, FSP_FSCTL_FILE_INFO* info) {
    auto* node = static_cast<OpenNode*>(nodeCtx);
    zc_zone_entry entry{};
    const int st = node->isDir ? zc_zone_stat(ctxOf(fs)->zone, node->path.c_str(), &entry)
                               : zc_zone_file_stat(ctxOf(fs)->zone, node->file, &entry);
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    fillFileInfo(entry, info);
    return STATUS_SUCCESS;
}

NTSTATUS setFileSize(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, UINT64 newSize, BOOLEAN setAlloc,
                     FSP_FSCTL_FILE_INFO* info) {
    if (setAlloc) {
        return getFileInfo(fs, nodeCtx, info);
    }
    auto* node = static_cast<OpenNode*>(nodeCtx);
    const int st = zc_zone_file_truncate(ctxOf(fs)->zone, node->file, static_cast<int64_t>(newSize));
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    return getFileInfo(fs, nodeCtx, info);
}

NTSTATUS overwriteNode(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, UINT32, BOOLEAN,
                       UINT64, FSP_FSCTL_FILE_INFO* info) {
    if (!ctxOf(fs)->writable) {
        return STATUS_MEDIA_WRITE_PROTECTED;
    }
    auto* node = static_cast<OpenNode*>(nodeCtx);
    if (node->isDir) {
        return STATUS_FILE_IS_A_DIRECTORY;
    }
    // Overwrite opens an existing file with empty contents. AllocationSize is
    // a reservation hint, not the new end of file.
    const int st = zc_zone_file_truncate(ctxOf(fs)->zone, node->file, 0);
    return st == ZC_OK ? getFileInfo(fs, nodeCtx, info) : mapZoneStatus(st);
}

NTSTATUS renameNode(FSP_FILE_SYSTEM* fs, PVOID, PWSTR oldName, PWSTR newName, BOOLEAN replaceIfExists) {
    const std::string oldPath = wideToUtf8Path(oldName);
    const std::string newPath = wideToUtf8Path(newName);
    const int flags = replaceIfExists ? 0 : ZC_ZONE_RENAME_NOREPLACE;
    return mapZoneStatus(zc_zone_rename(ctxOf(fs)->zone, oldPath.c_str(), newPath.c_str(), flags));
}

NTSTATUS canDelete(FSP_FILE_SYSTEM* fs, PVOID, PWSTR fileName) {
    if (!ctxOf(fs)->writable) {
        return STATUS_MEDIA_WRITE_PROTECTED;
    }
    zc_zone_entry entry{};
    const std::string path = wideToUtf8Path(fileName);
    const int st = zc_zone_stat(ctxOf(fs)->zone, path.c_str(), &entry);
    return mapZoneStatus(st);
}

VOID cleanupNode(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, PWSTR, ULONG flags) {
    auto* ctx = ctxOf(fs);
    auto* node = static_cast<OpenNode*>(nodeCtx);
    if ((flags & FspCleanupDelete) != 0 && ctx->writable) {
        if (node->isDir) {
            zc_zone_rmdir(ctx->zone, node->path.c_str());
        } else {
            zc_zone_unlink(ctx->zone, node->path.c_str());
        }
    }
}

NTSTATUS readDirectory(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, PWSTR, PWSTR marker,
                       PVOID buffer, ULONG length, PULONG bytesTransferred) {
    auto* ctx = ctxOf(fs);
    auto* node = static_cast<OpenNode*>(nodeCtx);
    std::array<char, 512> nameBuf{};
    *bytesTransferred = 0;
    std::array<BYTE, sizeof(FSP_FSCTL_DIR_INFO) + 512 * sizeof(WCHAR)> dirEntryBuf{};
    bool pastMarker = (marker == nullptr || marker[0] == L'\0');
    const std::wstring markerW = marker ? marker : L"";
    for (std::size_t i = 0;; ++i) {
        zc_zone_entry entry{};
        const int st = zc_zone_dir_read(ctx->zone, node->dir, i, nameBuf.data(), nameBuf.size(), &entry);
        if (st == ZC_ZONE_END) {
            break;
        }
        if (st != ZC_OK) {
            return mapZoneStatus(st);
        }
        const std::wstring wideName = utf8ToWide(nameBuf.data());
        if (!pastMarker) {
            if (wideName == markerW) {
                pastMarker = true;
            }
            continue;
        }
        auto* dirInfo = reinterpret_cast<FSP_FSCTL_DIR_INFO*>(dirEntryBuf.data());
        std::memset(dirInfo, 0, sizeof(*dirInfo));
        dirInfo->Size = static_cast<UINT16>(sizeof(FSP_FSCTL_DIR_INFO) + wideName.size() * sizeof(WCHAR));
        fillFileInfo(entry, &dirInfo->FileInfo);
        std::memcpy(dirInfo->FileNameBuf, wideName.data(), wideName.size() * sizeof(WCHAR));
        if (!ctx->addDirInfo(dirInfo, buffer, length, bytesTransferred)) {
            return STATUS_SUCCESS;
        }
    }
    ctx->addDirInfo(nullptr, buffer, length, bytesTransferred);
    return STATUS_SUCCESS;
}

FSP_FILE_SYSTEM_INTERFACE makeWinFspInterface() {
    FSP_FILE_SYSTEM_INTERFACE iface{};
    iface.GetVolumeInfo = getVolumeInfo;
    iface.GetSecurityByName = getSecurityByName;
    iface.GetSecurity = getSecurity;
    iface.Open = openNode;
    iface.Create = createNode;
    iface.Overwrite = overwriteNode;
    iface.Close = closeNode;
    iface.Read = readNode;
    iface.Write = writeNode;
    iface.Flush = flushNode;
    iface.GetFileInfo = getFileInfo;
    iface.SetFileSize = setFileSize;
    iface.Rename = renameNode;
    iface.CanDelete = canDelete;
    iface.Cleanup = cleanupNode;
    iface.ReadDirectory = readDirectory;
    return iface;
}

#endif // DEZED_WINFSP

} // namespace

bool isWinFspAvailable() {
    const std::wstring dllPath = queryWinFspDllPath();
    HMODULE mod = LoadLibraryW(dllPath.c_str());
    if (!mod) {
        return false;
    }
    FreeLibrary(mod);
    return true;
}

int runWinFspMount(zc_zone_handle zone, const WinFspMountOptions& options, std::string& errorMessage) {
#ifndef DEZED_WINFSP
    (void)zone;
    (void)options;
    errorMessage = "WinFsp support was not compiled into this build (configure with -DDEZED_WINFSP_DIR=...)";
    return 1;
#else
    const std::wstring dllPath = queryWinFspDllPath();
    HMODULE dll = LoadLibraryW(dllPath.c_str());
    if (!dll) {
        errorMessage = "WinFsp runtime (winfsp-x64.dll) is not installed";
        return 1;
    }

    using CreateFn = NTSTATUS(NTAPI*)(PWSTR, const FSP_FSCTL_VOLUME_PARAMS*,
                                      const FSP_FILE_SYSTEM_INTERFACE*, FSP_FILE_SYSTEM**);
    using SetMountFn = NTSTATUS(NTAPI*)(FSP_FILE_SYSTEM*, PWSTR);
    using StartFn = NTSTATUS(NTAPI*)(FSP_FILE_SYSTEM*, ULONG);
    using StopFn = VOID(NTAPI*)(FSP_FILE_SYSTEM*);
    using DeleteFn = VOID(NTAPI*)(FSP_FILE_SYSTEM*);

    const auto pCreate = reinterpret_cast<CreateFn>(GetProcAddress(dll, "FspFileSystemCreate"));
    const auto pSetMount = reinterpret_cast<SetMountFn>(GetProcAddress(dll, "FspFileSystemSetMountPoint"));
    const auto pStart = reinterpret_cast<StartFn>(GetProcAddress(dll, "FspFileSystemStartDispatcher"));
    const auto pStop = reinterpret_cast<StopFn>(GetProcAddress(dll, "FspFileSystemStopDispatcher"));
    const auto pDelete = reinterpret_cast<DeleteFn>(GetProcAddress(dll, "FspFileSystemDelete"));
    const auto pAddDirInfo = reinterpret_cast<decltype(&FspFileSystemAddDirInfo)>(
        GetProcAddress(dll, "FspFileSystemAddDirInfo"));
    if (!pCreate || !pSetMount || !pStart || !pStop || !pDelete || !pAddDirInfo) {
        FreeLibrary(dll);
        errorMessage = "WinFsp DLL is missing required entry points";
        return 1;
    }

    std::string label = options.displayLabel.empty() ? "ZoneCentral" : options.displayLabel;
    if (!options.writable) {
        label += " (Read-Only)";
    }
    WinFspContext ctx{zone, options.writable, utf8ToWide(label), pAddDirInfo};

    // This per-user mount has one fixed descriptor for all entries. Restrict it
    // to the current user and SYSTEM; ZoneCentral does not store Windows ACLs.
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        FreeLibrary(dll);
        errorMessage = "could not query mount owner";
        return 1;
    }
    DWORD tokenSize = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &tokenSize);
    std::vector<BYTE> tokenInfo(tokenSize);
    const BOOL gotUser = GetTokenInformation(token, TokenUser, tokenInfo.data(), tokenSize, &tokenSize);
    CloseHandle(token);
    LPWSTR sid = nullptr;
    if (!gotUser || !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(tokenInfo.data())->User.Sid, &sid)) {
        FreeLibrary(dll);
        errorMessage = "could not determine mount owner";
        return 1;
    }
    const std::wstring sddl = std::wstring(L"O:") + sid + L"G:" + sid +
        L"D:P(A;;FA;;;SY)(A;;FA;;;" + sid + L")";
    LocalFree(sid);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &ctx.security, nullptr)) {
        FreeLibrary(dll);
        errorMessage = "could not create mount security descriptor";
        return 1;
    }
    struct SecurityGuard {
        PSECURITY_DESCRIPTOR value;
        ~SecurityGuard() { LocalFree(value); }
    } securityGuard{ctx.security};

    FSP_FSCTL_VOLUME_PARAMS params{};
    params.SectorSize = 512;
    params.SectorsPerAllocationUnit = 8;
    params.MaxComponentLength = 255;
    params.VolumeSerialNumber = 0x5A434544;
    params.FileInfoTimeout = 1000;
    params.CaseSensitiveSearch = 0;
    params.CasePreservedNames = 1;
    params.UnicodeOnDisk = 1;
    params.ReadOnlyVolume = options.writable ? 0 : 1;
    params.PostCleanupWhenModifiedOnly = 1;
    wcscpy_s(params.FileSystemName, L"dezed");

    auto iface = makeWinFspInterface();

    FSP_FILE_SYSTEM* fs = nullptr;
    const NTSTATUS created = pCreate(L"" FSP_FSCTL_DISK_DEVICE_NAME, &params, &iface, &fs);
    if (!NT_SUCCESS(created)) {
        FreeLibrary(dll);
        errorMessage = "could not create WinFsp filesystem instance";
        return 1;
    }
    fs->UserContext = &ctx;

    const auto alloc = allocateDriveLetter(
        [](char letter) {
            const DWORD mask = GetLogicalDrives();
            return (mask & (1u << (letter - 'A'))) != 0;
        },
        [&](char letter) {
            wchar_t mount[] = {static_cast<wchar_t>(letter), L':', L'\0'};
            const NTSTATUS st = pSetMount(fs, mount);
            if (NT_SUCCESS(st)) {
                return DriveBindResult::ok;
            }
            if (st == STATUS_OBJECT_NAME_COLLISION || st == STATUS_ACCESS_DENIED) {
                return DriveBindResult::busy;
            }
            return DriveBindResult::error;
        });

    if (alloc.status != DriveAllocationStatus::ok) {
        pDelete(fs);
        FreeLibrary(dll);
        errorMessage = alloc.status == DriveAllocationStatus::exhausted
                           ? "no free drive letter available among X:, Y:, Z:"
                           : "could not bind WinFsp drive letter";
        return 1;
    }

    if (!NT_SUCCESS(pStart(fs, 0))) {
        pDelete(fs);
        FreeLibrary(dll);
        errorMessage = "could not start WinFsp dispatcher";
        return 1;
    }

    if (options.onReady) {
        options.onReady(alloc.mountPoint + "\\");
    }
    while (!(options.stopFlag && options.stopFlag->load())) {
        Sleep(100);
    }
    pStop(fs);
    pDelete(fs);
    FreeLibrary(dll);
    return 0;
#endif
}

} // namespace dezed::fs
