#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <knownfolders.h>
#include <sddl.h>
#include <shlobj.h>

#include "drive_letter.hpp"
#include "winfsp_mount.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <climits>
#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#ifdef DEZED_WINFSP
#if defined(__MINGW32__) && defined(_ReadWriteBarrier)
// WinFsp declares this intrinsic as a function; newer MinGW defines a macro.
#pragma push_macro("_ReadWriteBarrier")
#undef _ReadWriteBarrier
inline void dezedWinFspReadWriteBarrier() { __asm__ __volatile__("" ::: "memory"); }
#define _ReadWriteBarrier dezedWinFspReadWriteBarrier
#define DEZED_RESTORE_READ_WRITE_BARRIER
#endif
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunknown-pragmas"
#pragma GCC diagnostic ignored "-Wpedantic"
#pragma GCC diagnostic ignored "-Wattributes"
#pragma GCC diagnostic ignored "-Wparentheses"
#endif
#include <winfsp/winfsp.h>
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
#ifdef DEZED_RESTORE_READ_WRITE_BARRIER
#pragma pop_macro("_ReadWriteBarrier")
#undef DEZED_RESTORE_READ_WRITE_BARRIER
#endif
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

std::wstring explorerDriveClsid(char letter) {
    switch (letter) {
    case 'X': return L"{7D4E8C10-5A3B-4E21-9F60-000000000058}";
    case 'Y': return L"{7D4E8C10-5A3B-4E21-9F60-000000000059}";
    case 'Z': return L"{7D4E8C10-5A3B-4E21-9F60-00000000005A}";
    default: return {};
    }
}

DWORD explorerDriveSortOrder(char letter) {
    switch (letter) {
    case 'X': return 0x51;
    case 'Y': return 0x52;
    case 'Z': return 0x53;
    default: return 0x51;
    }
}

std::string formatWinFspVolumeLabel(std::string_view volumeLabel, bool writable) {
    while (!volumeLabel.empty() &&
           (volumeLabel.front() == ' ' || volumeLabel.front() == '\t' ||
            volumeLabel.front() == '\r' || volumeLabel.front() == '\n')) {
        volumeLabel.remove_prefix(1);
    }
    while (!volumeLabel.empty() &&
           (volumeLabel.back() == ' ' || volumeLabel.back() == '\t' ||
            volumeLabel.back() == '\r' || volumeLabel.back() == '\n')) {
        volumeLabel.remove_suffix(1);
    }
    std::string label = volumeLabel.empty() ? "dezed" : ("dezed " + std::string(volumeLabel));
    if (!writable) {
        label += " (Read-Only)";
    }
    return label;
}

std::wstring explorerDriveDisplayTitle(const std::wstring& label, char letter) {
    const std::wstring base = label.empty() ? L"dezed" : label;
    std::wstring title = base;
    title += L" (";
    title.push_back(static_cast<wchar_t>(letter));
    title += L":)";
    return title;
}

bool setRegStringValue(HKEY root, const std::wstring& subkey, const wchar_t* name,
                       const std::wstring& value, DWORD type = REG_SZ) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(root, subkey.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) !=
        ERROR_SUCCESS) {
        return false;
    }
    const DWORD bytes = static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t));
    const LONG rc = RegSetValueExW(key, name, 0, type,
                                   reinterpret_cast<const BYTE*>(value.c_str()), bytes);
    RegCloseKey(key);
    return rc == ERROR_SUCCESS;
}

bool setRegDwordValue(HKEY root, const std::wstring& subkey, const wchar_t* name, DWORD value) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(root, subkey.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) !=
        ERROR_SUCCESS) {
        return false;
    }
    const LONG rc = RegSetValueExW(key, name, 0, REG_DWORD,
                                   reinterpret_cast<const BYTE*>(&value), sizeof(value));
    RegCloseKey(key);
    return rc == ERROR_SUCCESS;
}

struct ScopedComInit {
    bool initialized = false;
    ScopedComInit() {
        const HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        initialized = SUCCEEDED(hr);
    }
    ~ScopedComInit() {
        if (initialized) {
            CoUninitialize();
        }
    }
};

void notifyShellKnownFolder(REFKNOWNFOLDERID folderId) {
    PIDLIST_ABSOLUTE pidl = nullptr;
    if (SUCCEEDED(SHGetKnownFolderIDList(folderId, KF_FLAG_DEFAULT, nullptr, &pidl)) && pidl) {
        SHChangeNotify(SHCNE_UPDATEDIR, SHCNF_IDLIST | SHCNF_FLUSH, pidl, nullptr);
        CoTaskMemFree(pidl);
    }
}

PIDLIST_ABSOLUTE parseExplorerClsidPidl(const std::wstring& clsid) {
    const std::wstring parsingName = L"::" + clsid;
    PIDLIST_ABSOLUTE pidl = nullptr;
    if (SUCCEEDED(SHParseDisplayName(parsingName.c_str(), nullptr, &pidl, 0, nullptr))) {
        return pidl;
    }
    return nullptr;
}

void writeExplorerClsidKeys(const std::wstring& clsidKey, const std::wstring& title,
                            DWORD sortOrder, const wchar_t* rootPath) {
    setRegStringValue(HKEY_CURRENT_USER, clsidKey, nullptr, title);
    setRegDwordValue(HKEY_CURRENT_USER, clsidKey, L"System.IsPinnedToNameSpaceTree", 1);
    setRegDwordValue(HKEY_CURRENT_USER, clsidKey, L"SortOrderIndex", sortOrder);

    setRegStringValue(HKEY_CURRENT_USER, clsidKey + L"\\DefaultIcon", nullptr,
                      L"%SystemRoot%\\System32\\imageres.dll,-32", REG_EXPAND_SZ);
    setRegStringValue(HKEY_CURRENT_USER, clsidKey + L"\\InProcServer32", nullptr,
                      L"%SystemRoot%\\System32\\shell32.dll", REG_EXPAND_SZ);
    setRegStringValue(HKEY_CURRENT_USER, clsidKey + L"\\InProcServer32", L"ThreadingModel", L"Both");

    setRegStringValue(HKEY_CURRENT_USER, clsidKey + L"\\Instance", L"CLSID",
                      L"{0E5AAE11-A475-4c5b-AB00-C66DE400274E}");
    setRegDwordValue(HKEY_CURRENT_USER, clsidKey + L"\\Instance\\InitPropertyBag", L"Attributes", 0x11);
    setRegStringValue(HKEY_CURRENT_USER, clsidKey + L"\\Instance\\InitPropertyBag",
                      L"TargetFolderPath", rootPath);

    setRegDwordValue(HKEY_CURRENT_USER, clsidKey + L"\\ShellFolder", L"FolderValueFlags", 0x28);
    setRegDwordValue(HKEY_CURRENT_USER, clsidKey + L"\\ShellFolder", L"Attributes", 0xF080004Du);
}

void registerExplorerDriveEntry(char letter, const std::wstring& label) {
    const std::wstring clsid = explorerDriveClsid(letter);
    if (clsid.empty()) {
        return;
    }
    ScopedComInit com;
    const std::wstring title = explorerDriveDisplayTitle(label, letter);
    const wchar_t rootPath[] = {static_cast<wchar_t>(letter), L':', L'\\', L'\0'};
    const DWORD sortOrder = explorerDriveSortOrder(letter);

    // Register a per-user Shell Folder namespace entry pinned to File Explorer's
    // left navigation pane while hidden from the Desktop itself.
    writeExplorerClsidKeys(L"Software\\Classes\\CLSID\\" + clsid, title, sortOrder, rootPath);
    writeExplorerClsidKeys(L"Software\\Classes\\WOW6432Node\\CLSID\\" + clsid, title, sortOrder, rootPath);

    setRegDwordValue(HKEY_CURRENT_USER,
                     L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\HideDesktopIcons\\NewStartPanel",
                     clsid.c_str(), 1);
    setRegStringValue(HKEY_CURRENT_USER,
                      L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace\\" + clsid,
                      nullptr, title);

    SHChangeNotify(SHCNE_DRIVEADD, SHCNF_PATHW | SHCNF_FLUSH, rootPath, nullptr);
    notifyShellKnownFolder(FOLDERID_ComputerFolder);
    notifyShellKnownFolder(FOLDERID_Desktop);
    if (PIDLIST_ABSOLUTE itemPidl = parseExplorerClsidPidl(clsid)) {
        SHChangeNotify(SHCNE_MKDIR, SHCNF_IDLIST | SHCNF_FLUSH, itemPidl, nullptr);
        SHChangeNotify(SHCNE_UPDATEITEM, SHCNF_IDLIST | SHCNF_FLUSH, itemPidl, nullptr);
        CoTaskMemFree(itemPidl);
    }
}

void unregisterExplorerDriveEntry(char letter, bool notifyShell) {
    const std::wstring clsid = explorerDriveClsid(letter);
    if (clsid.empty()) {
        return;
    }
    ScopedComInit com;
    PIDLIST_ABSOLUTE itemPidl = notifyShell ? parseExplorerClsidPidl(clsid) : nullptr;

    const std::wstring nsKey =
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace\\" + clsid;
    const std::wstring clsidKey = L"Software\\Classes\\CLSID\\" + clsid;
    const std::wstring wowClsidKey = L"Software\\Classes\\WOW6432Node\\CLSID\\" + clsid;
    RegDeleteTreeW(HKEY_CURRENT_USER, nsKey.c_str());

    HKEY hideKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                      L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\HideDesktopIcons\\NewStartPanel",
                      0, KEY_SET_VALUE, &hideKey) == ERROR_SUCCESS) {
        RegDeleteValueW(hideKey, clsid.c_str());
        RegCloseKey(hideKey);
    }
    RegDeleteTreeW(HKEY_CURRENT_USER, clsidKey.c_str());
    RegDeleteTreeW(HKEY_CURRENT_USER, wowClsidKey.c_str());

    if (notifyShell) {
        if (itemPidl) {
            SHChangeNotify(SHCNE_RMDIR, SHCNF_IDLIST | SHCNF_FLUSH, itemPidl, nullptr);
            CoTaskMemFree(itemPidl);
        }
        const wchar_t rootPath[] = {static_cast<wchar_t>(letter), L':', L'\\', L'\0'};
        SHChangeNotify(SHCNE_DRIVEREMOVED, SHCNF_PATHW | SHCNF_FLUSH, rootPath, nullptr);
        notifyShellKnownFolder(FOLDERID_ComputerFolder);
        notifyShellKnownFolder(FOLDERID_Desktop);
    } else if (itemPidl) {
        CoTaskMemFree(itemPidl);
    }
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
    while (!utf8.empty() && utf8.back() == '/') {
        utf8.pop_back();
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

bool equalsIgnoreCaseUtf8(std::string_view a, std::string_view b) {
    if (a == b) {
        return true;
    }
    const std::wstring wa = utf8ToWide(a);
    const std::wstring wb = utf8ToWide(b);
    if (wa.size() != wb.size()) {
        return false;
    }
    return CompareStringOrdinal(wa.data(), static_cast<int>(wa.size()),
                                wb.data(), static_cast<int>(wb.size()), TRUE) == CSTR_EQUAL;
}

std::string toUpperAscii(std::string_view value) {
    std::string out(value);
    for (char& ch : out) {
        if (ch >= 'a' && ch <= 'z') {
            ch = static_cast<char>(ch - ('a' - 'A'));
        }
    }
    return out;
}

bool isProtectedZonePath(std::string_view relPath) {
    if (relPath.empty() || relPath == ".") {
        return false;
    }
    const std::size_t slash = relPath.rfind('/');
    const bool atRoot = (slash == std::string_view::npos);
    const std::string_view base = atRoot ? relPath : relPath.substr(slash + 1);
    const std::string upper = toUpperAscii(base);
    if (upper == ".ZCCTL") {
        return true;
    }
    if (atRoot) {
        if (upper == "ZONE.SAV") {
            return true;
        }
        if (upper.size() >= 5 && upper.starts_with("__") && upper.find(".ZC", 2) != std::string::npos) {
            return true;
        }
        if (upper.ends_with(".ZAF")) {
            return true;
        }
    }
    return false;
}

bool wantsFileWrite(UINT32 createOptions, UINT32 grantedAccess) {
    const UINT32 disposition = (createOptions >> 24) & 0xffu;
    if (disposition == FILE_OVERWRITE ||
        disposition == FILE_OVERWRITE_IF ||
        disposition == FILE_SUPERSEDE) {
        return true;
    }
    return (grantedAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0;
}

std::string resolveZonePath(zc_zone_handle zone, const std::string& rawPath, bool resolveLeaf,
                            bool* matchedExisting = nullptr) {
    if (matchedExisting) {
        *matchedExisting = false;
    }
    if (rawPath.empty() || rawPath == ".") {
        if (matchedExisting) {
            *matchedExisting = true;
        }
        return ".";
    }
    if (zone == 0) {
        return rawPath;
    }
    if (resolveLeaf) {
        zc_zone_entry entry{};
        if (zc_zone_stat(zone, rawPath.c_str(), &entry) == ZC_OK) {
            if (matchedExisting) {
                *matchedExisting = true;
            }
            return rawPath;
        }
    }

    std::vector<std::string_view> parts;
    std::size_t start = 0;
    while (start < rawPath.size()) {
        const std::size_t slash = rawPath.find('/', start);
        const std::size_t end = (slash == std::string::npos) ? rawPath.size() : slash;
        if (end > start) {
            parts.emplace_back(rawPath.data() + start, end - start);
        }
        if (slash == std::string::npos) {
            break;
        }
        start = slash + 1;
    }
    if (parts.empty()) {
        if (matchedExisting) {
            *matchedExisting = true;
        }
        return ".";
    }

    std::string current = ".";
    std::array<char, 512> nameBuf{};
    bool allMatched = true;
    for (std::size_t idx = 0; idx < parts.size(); ++idx) {
        const bool isLast = (idx + 1 == parts.size());
        const std::string_view part = parts[idx];
        const std::string candidate = (current == ".") ? std::string(part)
                                                       : (current + "/" + std::string(part));
        if (!isLast || resolveLeaf) {
            zc_zone_entry entry{};
            if (zc_zone_stat(zone, candidate.c_str(), &entry) == ZC_OK) {
                current = candidate;
                continue;
            }
            bool found = false;
            for (std::size_t i = 0;; ++i) {
                zc_zone_entry child{};
                const int st = zc_zone_readdir(zone, current.c_str(), i,
                                               nameBuf.data(), nameBuf.size(), &child);
                if (st != ZC_OK) {
                    break;
                }
                if (equalsIgnoreCaseUtf8(nameBuf.data(), part)) {
                    current = (current == ".") ? std::string(nameBuf.data())
                                               : (current + "/" + std::string(nameBuf.data()));
                    found = true;
                    break;
                }
            }
            if (!found) {
                allMatched = false;
                current = candidate;
                for (std::size_t rest = idx + 1; rest < parts.size(); ++rest) {
                    current.push_back('/');
                    current.append(parts[rest]);
                }
                break;
            }
        } else {
            // Preserve caller's leaf casing for creation/rename targets, while
            // still reporting if a case-insensitive sibling already exists.
            if (matchedExisting) {
                for (std::size_t i = 0;; ++i) {
                    zc_zone_entry child{};
                    const int st = zc_zone_readdir(zone, current.c_str(), i,
                                                   nameBuf.data(), nameBuf.size(), &child);
                    if (st != ZC_OK) {
                        break;
                    }
                    if (equalsIgnoreCaseUtf8(nameBuf.data(), part)) {
                        *matchedExisting = true;
                        break;
                    }
                }
            }
            current = candidate;
            allMatched = false;
        }
    }
    if (matchedExisting && resolveLeaf) {
        *matchedExisting = allMatched;
    }
    return current;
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

constexpr UINT64 kFileTimeEpochDiffSeconds = 11644473600ULL;
constexpr UINT64 kFileTimeTicksPerSecond = 10000000ULL;

UINT64 unixToFileTime(INT64 seconds, INT32 nanos) {
    return (static_cast<UINT64>(seconds) + kFileTimeEpochDiffSeconds) * kFileTimeTicksPerSecond +
           static_cast<UINT64>(nanos) / 100ULL;
}

bool fileTimeToUnix(UINT64 fileTime, INT64& seconds, INT32& nanos) {
    if (fileTime == 0 || fileTime >= static_cast<UINT64>(-2LL)) {
        return false;
    }
    constexpr UINT64 kEpochOffset = kFileTimeEpochDiffSeconds * kFileTimeTicksPerSecond;
    if (fileTime < kEpochOffset) {
        return false;
    }
    const UINT64 sinceEpoch = fileTime - kEpochOffset;
    seconds = static_cast<INT64>(sinceEpoch / kFileTimeTicksPerSecond);
    nanos = static_cast<INT32>((sinceEpoch % kFileTimeTicksPerSecond) * 100ULL);
    return true;
}

UINT32 fileAttributesForEntry(const zc_zone_entry& entry, std::string_view relPath) {
    if (entry.is_directory) {
        return FILE_ATTRIBUTE_DIRECTORY;
    }
    if (isProtectedZonePath(relPath)) {
        return FILE_ATTRIBUTE_READONLY;
    }
    return FILE_ATTRIBUTE_NORMAL;
}

void fillFileInfo(const zc_zone_entry& entry, FSP_FSCTL_FILE_INFO* info, std::string_view relPath = {}) {
    std::memset(info, 0, sizeof(*info));
    info->FileAttributes = fileAttributesForEntry(entry, relPath);
    info->FileSize = entry.is_directory ? 0 : static_cast<UINT64>(entry.size);
    info->AllocationSize = (info->FileSize + 4095ULL) & ~4095ULL;
    const UINT64 ts = unixToFileTime(entry.modified_seconds, entry.modified_nanoseconds);
    info->CreationTime = ts;
    info->LastAccessTime = ts;
    info->LastWriteTime = ts;
    info->ChangeTime = ts;
    info->HardLinks = static_cast<UINT32>(entry.link_count ? entry.link_count : 1);
}

UINT32 deriveWinFspVolumeSerial(std::string_view sourceRoot) {
    if (sourceRoot.empty()) {
        return 0x5A434544u;
    }
    UINT32 hash = 2166136261u;
    for (unsigned char ch : sourceRoot) {
        if (ch >= 'a' && ch <= 'z') {
            ch = static_cast<unsigned char>(ch - ('a' - 'A'));
        }
        hash ^= ch;
        hash *= 16777619u;
    }
    const UINT32 serial = hash ^ 0x5A434544u;
    return serial == 0 ? 0x5A434544u : serial;
}

FSP_FSCTL_VOLUME_PARAMS makeWinFspVolumeParams(bool writable, UINT32 volumeSerial = 0x5A434544u) {
    FSP_FSCTL_VOLUME_PARAMS params{};
    params.SectorSize = 512;
    params.SectorsPerAllocationUnit = 8;
    params.MaxComponentLength = 255;
    params.VolumeSerialNumber = volumeSerial;
    params.FileInfoTimeout = 1000;
    params.CaseSensitiveSearch = 0;
    params.CasePreservedNames = 1;
    params.UnicodeOnDisk = 1;
    params.ReadOnlyVolume = writable ? 0 : 1;
    params.PostCleanupWhenModifiedOnly = 1;
    // Each Open/Create allocates its own OpenNode handle; pair it 1:1 with Close via UserContext2.
    params.UmFileContextIsUserContext2 = 1;
    wcscpy_s(params.FileSystemName, L"dezed");
    return params;
}

struct WinFspContext {
    zc_zone_handle zone = 0;
    bool writable = false;
    std::wstring label;
    decltype(&FspFileSystemAddDirInfo) addDirInfo = nullptr;
    PSECURITY_DESCRIPTOR security = nullptr;
    std::wstring sourceRoot;
};

struct OpenNode {
    bool isDir = false;
    zc_zone_file file = 0;
    zc_zone_dir dir = 0;
    int openFlags = ZC_ZONE_FILE_READ;
    std::string path;
};

WinFspContext* ctxOf(FSP_FILE_SYSTEM* fs) {
    return static_cast<WinFspContext*>(fs->UserContext);
}

NTSTATUS getVolumeInfo(FSP_FILE_SYSTEM* fs, FSP_FSCTL_VOLUME_INFO* info) {
    auto* ctx = ctxOf(fs);
    std::memset(info, 0, sizeof(*info));
    info->TotalSize = 1024ULL * 1024ULL * 1024ULL;
    info->FreeSize = ctx->writable ? 512ULL * 1024ULL * 1024ULL : 0;
    if (!ctx->sourceRoot.empty()) {
        ULARGE_INTEGER freeBytes{};
        ULARGE_INTEGER totalBytes{};
        if (GetDiskFreeSpaceExW(ctx->sourceRoot.c_str(), &freeBytes, &totalBytes, nullptr)) {
            info->TotalSize = totalBytes.QuadPart;
            info->FreeSize = ctx->writable ? freeBytes.QuadPart : 0;
        }
    }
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
    auto* ctx = ctxOf(fs);
    zc_zone_entry entry{};
    const std::string path = resolveZonePath(ctx->zone, wideToUtf8Path(fileName), true);
    const int st = zc_zone_stat(ctx->zone, path.c_str(), &entry);
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    if (attributes) {
        *attributes = fileAttributesForEntry(entry, path);
    }
    return getSecurity(fs, nullptr, security, size);
}

NTSTATUS openNode(FSP_FILE_SYSTEM* fs, PWSTR fileName, UINT32 createOptions, UINT32 grantedAccess,
                  PVOID* outCtx, FSP_FSCTL_FILE_INFO* info) {
    auto* ctx = ctxOf(fs);
    const std::string path = resolveZonePath(ctx->zone, wideToUtf8Path(fileName), true);
    zc_zone_entry entry{};
    int st = zc_zone_stat(ctx->zone, path.c_str(), &entry);
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    if (entry.is_directory && (createOptions & FILE_NON_DIRECTORY_FILE) != 0) {
        return STATUS_FILE_IS_A_DIRECTORY;
    }
    if (!entry.is_directory && (createOptions & FILE_DIRECTORY_FILE) != 0) {
        return STATUS_NOT_A_DIRECTORY;
    }
    auto* node = new OpenNode();
    node->isDir = entry.is_directory != 0;
    node->path = path;
    if (node->isDir) {
        st = zc_zone_dir_open(ctx->zone, path.c_str(), &node->dir);
    } else {
        const bool wantWrite = ctx->writable && wantsFileWrite(createOptions, grantedAccess);
        node->openFlags = wantWrite ? (ZC_ZONE_FILE_READ | ZC_ZONE_FILE_WRITE) : ZC_ZONE_FILE_READ;
        st = zc_zone_file_open_flags(ctx->zone, path.c_str(), node->openFlags, &node->file);
    }
    if (st != ZC_OK) {
        delete node;
        return mapZoneStatus(st);
    }
    fillFileInfo(entry, info, path);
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
    bool siblingExists = false;
    const std::string path = resolveZonePath(ctx->zone, wideToUtf8Path(fileName), false, &siblingExists);
    if (siblingExists) {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    if (isProtectedZonePath(path)) {
        return STATUS_ACCESS_DENIED;
    }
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
    node->openFlags = ZC_ZONE_FILE_READ | ZC_ZONE_FILE_WRITE;
    node->path = path;
    fillFileInfo(entry, info, path);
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
    if (!node || node->isDir) {
        return STATUS_INVALID_HANDLE;
    }
    if (node->file == 0) {
        return STATUS_FILE_DELETED;
    }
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
    if (!node || node->isDir) {
        return STATUS_INVALID_HANDLE;
    }
    if (node->file == 0) {
        return STATUS_FILE_DELETED;
    }
    int64_t targetOffset = static_cast<int64_t>(offset);
    ULONG effectiveLength = length;
    if (writeToEnd || constrainedIo) {
        zc_zone_entry cur{};
        const int statSt = zc_zone_file_stat(ctx->zone, node->file, &cur);
        if (statSt != ZC_OK) {
            return mapZoneStatus(statSt);
        }
        if (constrainedIo) {
            if (offset >= static_cast<UINT64>(cur.size)) {
                *bytesWritten = 0;
                fillFileInfo(cur, info, node->path);
                return STATUS_SUCCESS;
            }
            const UINT64 remaining = static_cast<UINT64>(cur.size) - offset;
            if (effectiveLength > remaining) {
                effectiveLength = static_cast<ULONG>(remaining);
            }
        } else if (writeToEnd) {
            targetOffset = cur.size;
        }
    }
    std::size_t written = 0;
    const int st = zc_zone_write(ctx->zone, node->file, targetOffset, buffer, effectiveLength, &written);
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    *bytesWritten = static_cast<ULONG>(written);
    zc_zone_entry entry{};
    if (zc_zone_file_stat(ctx->zone, node->file, &entry) == ZC_OK) {
        fillFileInfo(entry, info, node->path);
    }
    return STATUS_SUCCESS;
}

NTSTATUS getFileInfo(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, FSP_FSCTL_FILE_INFO* info) {
    auto* node = static_cast<OpenNode*>(nodeCtx);
    if (!node) {
        return STATUS_INVALID_HANDLE;
    }
    if (!node->isDir && node->file == 0) {
        return STATUS_FILE_DELETED;
    }
    zc_zone_entry entry{};
    const int st = node->isDir ? zc_zone_stat(ctxOf(fs)->zone, node->path.c_str(), &entry)
                               : zc_zone_file_stat(ctxOf(fs)->zone, node->file, &entry);
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    fillFileInfo(entry, info, node->path);
    return STATUS_SUCCESS;
}

NTSTATUS flushNode(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, FSP_FSCTL_FILE_INFO* info) {
    auto* ctx = ctxOf(fs);
    if (!nodeCtx) {
        return mapZoneStatus(zc_zone_sync(ctx->zone));
    }
    auto* node = static_cast<OpenNode*>(nodeCtx);
    if (node->isDir) {
        return getFileInfo(fs, nodeCtx, info);
    }
    if (node->file == 0) {
        return STATUS_FILE_DELETED;
    }
    const int st = zc_zone_file_sync(ctx->zone, node->file);
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    return getFileInfo(fs, nodeCtx, info);
}

NTSTATUS setBasicInfo(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, UINT32,
                      UINT64, UINT64, UINT64 lastWriteTime, UINT64,
                      FSP_FSCTL_FILE_INFO* info) {
    auto* ctx = ctxOf(fs);
    if (!ctx->writable) {
        return STATUS_MEDIA_WRITE_PROTECTED;
    }
    auto* node = static_cast<OpenNode*>(nodeCtx);
    if (!node) {
        return STATUS_INVALID_HANDLE;
    }
    if (!node->isDir && node->file == 0) {
        return STATUS_FILE_DELETED;
    }
    INT64 sec = 0;
    INT32 nsec = 0;
    if (fileTimeToUnix(lastWriteTime, sec, nsec)) {
        const int st = zc_zone_set_times(ctx->zone, node->path.c_str(), sec, nsec);
        if (st != ZC_OK) {
            return mapZoneStatus(st);
        }
    }
    return getFileInfo(fs, nodeCtx, info);
}

NTSTATUS setFileSize(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, UINT64 newSize, BOOLEAN setAlloc,
                     FSP_FSCTL_FILE_INFO* info) {
    auto* ctx = ctxOf(fs);
    if (!ctx->writable) {
        return STATUS_MEDIA_WRITE_PROTECTED;
    }
    auto* node = static_cast<OpenNode*>(nodeCtx);
    if (!node || node->isDir) {
        return STATUS_INVALID_HANDLE;
    }
    if (node->file == 0) {
        return STATUS_FILE_DELETED;
    }
    if (setAlloc) {
        zc_zone_entry cur{};
        const int statSt = zc_zone_file_stat(ctx->zone, node->file, &cur);
        if (statSt != ZC_OK) {
            return mapZoneStatus(statSt);
        }
        if (newSize < static_cast<UINT64>(cur.size)) {
            const int st = zc_zone_file_truncate(ctx->zone, node->file, static_cast<int64_t>(newSize));
            if (st != ZC_OK) {
                return mapZoneStatus(st);
            }
        }
        return getFileInfo(fs, nodeCtx, info);
    }
    const int st = zc_zone_file_truncate(ctx->zone, node->file, static_cast<int64_t>(newSize));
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
    if (!node) {
        return STATUS_INVALID_HANDLE;
    }
    if (node->isDir) {
        return STATUS_FILE_IS_A_DIRECTORY;
    }
    if (node->file == 0) {
        return STATUS_FILE_DELETED;
    }
    // Overwrite opens an existing file with empty contents. AllocationSize is
    // a reservation hint, not the new end of file.
    const int st = zc_zone_file_truncate(ctxOf(fs)->zone, node->file, 0);
    return st == ZC_OK ? getFileInfo(fs, nodeCtx, info) : mapZoneStatus(st);
}

NTSTATUS renameNode(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, PWSTR oldName, PWSTR newName,
                    BOOLEAN replaceIfExists) {
    auto* ctx = ctxOf(fs);
    if (!ctx->writable) {
        return STATUS_MEDIA_WRITE_PROTECTED;
    }
    auto* node = static_cast<OpenNode*>(nodeCtx);
    const std::string oldPath = (node && !node->path.empty())
                                    ? node->path
                                    : resolveZonePath(ctx->zone, wideToUtf8Path(oldName), true);
    bool targetExists = false;
    const std::string newPath = resolveZonePath(ctx->zone, wideToUtf8Path(newName), false, &targetExists);
    const bool caseOnly = equalsIgnoreCaseUtf8(oldPath, newPath);
    if (targetExists && !caseOnly && !replaceIfExists) {
        return STATUS_OBJECT_NAME_COLLISION;
    }

    // Release our open handle on the source file before renaming on Windows so
    // the backing rename (and short-file unlink) cannot be blocked by our handle.
    const bool hadOpenFile = (node && !node->isDir && node->file != 0);
    if (hadOpenFile) {
        zc_zone_file_close(ctx->zone, node->file);
        node->file = 0;
    }

    const int flags = replaceIfExists ? 0 : ZC_ZONE_RENAME_NOREPLACE;
    int st = ZC_OK;
    if (targetExists && !caseOnly && replaceIfExists) {
        const std::string existingTarget = resolveZonePath(ctx->zone, newPath, true);
        st = zc_zone_rename(ctx->zone, oldPath.c_str(), existingTarget.c_str(), flags);
        if (st == ZC_OK && existingTarget != newPath) {
            st = zc_zone_rename(ctx->zone, existingTarget.c_str(), newPath.c_str(), 0);
        }
    } else {
        st = zc_zone_rename(ctx->zone, oldPath.c_str(), newPath.c_str(), flags);
    }

    if (st == ZC_OK) {
        if (node) {
            node->path = newPath;
            if (hadOpenFile) {
                (void)zc_zone_file_open_flags(ctx->zone, newPath.c_str(), node->openFlags, &node->file);
            }
        }
        return STATUS_SUCCESS;
    }

    if (hadOpenFile) {
        (void)zc_zone_file_open_flags(ctx->zone, oldPath.c_str(), node->openFlags, &node->file);
    }
    return mapZoneStatus(st);
}

NTSTATUS canDelete(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, PWSTR fileName) {
    auto* ctx = ctxOf(fs);
    if (!ctx->writable) {
        return STATUS_MEDIA_WRITE_PROTECTED;
    }
    auto* node = static_cast<OpenNode*>(nodeCtx);
    const std::string path = (node && !node->path.empty())
                                 ? node->path
                                 : resolveZonePath(ctx->zone, wideToUtf8Path(fileName), true);
    if (path == "." || isProtectedZonePath(path)) {
        return STATUS_ACCESS_DENIED;
    }
    zc_zone_entry entry{};
    const int st = zc_zone_stat(ctx->zone, path.c_str(), &entry);
    if (st != ZC_OK) {
        return mapZoneStatus(st);
    }
    if (entry.is_directory) {
        std::array<char, 512> nameBuf{};
        zc_zone_entry child{};
        const int childSt = zc_zone_readdir(ctx->zone, path.c_str(), 0,
                                            nameBuf.data(), nameBuf.size(), &child);
        if (childSt == ZC_OK) {
            return STATUS_DIRECTORY_NOT_EMPTY;
        }
        if (childSt != ZC_ZONE_END) {
            return mapZoneStatus(childSt);
        }
    }
    return STATUS_SUCCESS;
}

VOID cleanupNode(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, PWSTR, ULONG flags) {
    auto* ctx = ctxOf(fs);
    auto* node = static_cast<OpenNode*>(nodeCtx);
    if (!node) {
        return;
    }
    if ((flags & FspCleanupDelete) != 0 && ctx->writable) {
        if (node->isDir) {
            if (node->dir != 0) {
                zc_zone_dir_close(ctx->zone, node->dir);
                node->dir = 0;
            }
            zc_zone_rmdir(ctx->zone, node->path.c_str());
        } else {
            if (node->file != 0) {
                zc_zone_file_close(ctx->zone, node->file);
                node->file = 0;
            }
            zc_zone_unlink(ctx->zone, node->path.c_str());
        }
    }
}

NTSTATUS readDirectory(FSP_FILE_SYSTEM* fs, PVOID nodeCtx, PWSTR, PWSTR marker,
                       PVOID buffer, ULONG length, PULONG bytesTransferred) {
    auto* ctx = ctxOf(fs);
    auto* node = static_cast<OpenNode*>(nodeCtx);
    if (!node || !node->isDir) {
        return STATUS_NOT_A_DIRECTORY;
    }
    *bytesTransferred = 0;
    const bool pastMarkerInit = (marker == nullptr || marker[0] == L'\0');
    if (pastMarkerInit) {
        zc_zone_dir freshDir = 0;
        if (zc_zone_dir_open(ctx->zone, node->path.c_str(), &freshDir) == ZC_OK) {
            if (node->dir != 0) {
                zc_zone_dir_close(ctx->zone, node->dir);
            }
            node->dir = freshDir;
        }
    }
    std::array<char, 512> nameBuf{};
    std::array<BYTE, sizeof(FSP_FSCTL_DIR_INFO) + 512 * sizeof(WCHAR)> dirEntryBuf{};
    bool pastMarker = pastMarkerInit;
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
        const std::string childPath = (node->path == ".")
                                          ? std::string(nameBuf.data())
                                          : (node->path + "/" + std::string(nameBuf.data()));
        auto* dirInfo = reinterpret_cast<FSP_FSCTL_DIR_INFO*>(dirEntryBuf.data());
        std::memset(dirInfo, 0, sizeof(*dirInfo));
        dirInfo->Size = static_cast<UINT16>(sizeof(FSP_FSCTL_DIR_INFO) + wideName.size() * sizeof(WCHAR));
        fillFileInfo(entry, &dirInfo->FileInfo, childPath);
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
    iface.SetBasicInfo = setBasicInfo;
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

void cleanupStaleExplorerDriveEntries() {
    ScopedComInit com;
    const DWORD logicalDrives = GetLogicalDrives();
    bool removedAny = false;
    for (const char letter : {'X', 'Y', 'Z'}) {
        if ((logicalDrives & (1u << (letter - 'A'))) == 0) {
            const std::wstring clsid = explorerDriveClsid(letter);
            const std::wstring nsKey =
                L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace\\" + clsid;
            HKEY probe = nullptr;
            if (RegOpenKeyExW(HKEY_CURRENT_USER, nsKey.c_str(), 0, KEY_READ, &probe) == ERROR_SUCCESS) {
                RegCloseKey(probe);
                PIDLIST_ABSOLUTE itemPidl = parseExplorerClsidPidl(clsid);
                unregisterExplorerDriveEntry(letter, false);
                if (itemPidl) {
                    SHChangeNotify(SHCNE_RMDIR, SHCNF_IDLIST | SHCNF_FLUSH, itemPidl, nullptr);
                    CoTaskMemFree(itemPidl);
                }
                removedAny = true;
            }
        }
    }
    if (removedAny) {
        notifyShellKnownFolder(FOLDERID_ComputerFolder);
        notifyShellKnownFolder(FOLDERID_Desktop);
    }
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

    const auto pCreate = std::bit_cast<CreateFn>(GetProcAddress(dll, "FspFileSystemCreate"));
    const auto pSetMount = std::bit_cast<SetMountFn>(GetProcAddress(dll, "FspFileSystemSetMountPoint"));
    const auto pStart = std::bit_cast<StartFn>(GetProcAddress(dll, "FspFileSystemStartDispatcher"));
    const auto pStop = std::bit_cast<StopFn>(GetProcAddress(dll, "FspFileSystemStopDispatcher"));
    const auto pDelete = std::bit_cast<DeleteFn>(GetProcAddress(dll, "FspFileSystemDelete"));
    const auto pAddDirInfo = std::bit_cast<decltype(&FspFileSystemAddDirInfo)>(
        GetProcAddress(dll, "FspFileSystemAddDirInfo"));
    if (!pCreate || !pSetMount || !pStart || !pStop || !pDelete || !pAddDirInfo) {
        FreeLibrary(dll);
        errorMessage = "WinFsp DLL is missing required entry points";
        return 1;
    }

    const std::string label = formatWinFspVolumeLabel(options.displayLabel, options.writable);
    WinFspContext ctx{zone, options.writable, utf8ToWide(label), pAddDirInfo, nullptr,
                      utf8ToWide(options.sourceRoot)};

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

    const FSP_FSCTL_VOLUME_PARAMS params =
        makeWinFspVolumeParams(options.writable, deriveWinFspVolumeSerial(options.sourceRoot));
    auto iface = makeWinFspInterface();

    FSP_FILE_SYSTEM* fs = nullptr;
    wchar_t deviceName[] = L"" FSP_FSCTL_DISK_DEVICE_NAME;
    const NTSTATUS created = pCreate(deviceName, &params, &iface, &fs);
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

    const char mountedLetter = alloc.mountPoint.empty() ? '\0' : alloc.mountPoint[0];
    registerExplorerDriveEntry(mountedLetter, ctx.label);

    if (options.onReady) {
        options.onReady(alloc.mountPoint + "\\");
    }
    while (!(options.stopFlag && options.stopFlag->load())) {
        Sleep(100);
    }
    pStop(fs);
    pDelete(fs);
    unregisterExplorerDriveEntry(mountedLetter, true);
    FreeLibrary(dll);
    return 0;
#endif
}

} // namespace dezed::fs
