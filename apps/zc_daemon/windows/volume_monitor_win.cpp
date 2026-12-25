#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <dbt.h>
#include <winioctl.h>

#include "volume_monitor_win.hpp"

#include <array>
#include <string>
#include <vector>

namespace dezed::daemon {
namespace {

constexpr wchar_t kMonitorWindowClass[] = L"dezed-usb-volume-monitor";

std::string wideToUtf8(const std::wstring& value) {
    if (value.empty()) {
        return {};
    }
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                         static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(size), '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                             static_cast<int>(value.size()), out.data(), size, nullptr, nullptr)) {
        return {};
    }
    return out;
}

bool isDriveUsb(wchar_t letter) {
    wchar_t devicePath[] = L"\\\\.\\X:";
    devicePath[4] = letter;
    HANDLE handle = CreateFileW(devicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_EXISTING, 0, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;
    std::array<BYTE, 1024> buffer{};
    DWORD returned = 0;
    const BOOL ok = DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY,
                                    &query, sizeof(query),
                                    buffer.data(), static_cast<DWORD>(buffer.size()),
                                    &returned, nullptr);
    CloseHandle(handle);
    if (!ok || returned < sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        return false;
    }
    const auto* desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buffer.data());
    return desc->BusType == BusTypeUsb;
}

bool isDriveWritable(wchar_t letter) {
    wchar_t root[] = L"X:\\";
    root[0] = letter;
    DWORD flags = 0;
    if (!GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, &flags, nullptr, 0)) {
        return false;
    }
    if ((flags & FILE_READ_ONLY_VOLUME) != 0) {
        return false;
    }
    wchar_t devicePath[] = L"\\\\.\\X:";
    devicePath[4] = letter;
    HANDLE handle = CreateFileW(devicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_EXISTING, 0, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return true;
    }
    DWORD returned = 0;
    const BOOL writable = DeviceIoControl(handle, IOCTL_DISK_IS_WRITABLE,
                                          nullptr, 0, nullptr, 0, &returned, nullptr);
    CloseHandle(handle);
    return writable != FALSE;
}

std::string queryVolumeGuid(wchar_t letter) {
    wchar_t root[] = L"X:\\";
    root[0] = letter;
    wchar_t guid[MAX_PATH]{};
    if (!GetVolumeNameForVolumeMountPointW(root, guid, MAX_PATH)) {
        return {};
    }
    return wideToUtf8(guid);
}

std::string queryVolumeLabel(wchar_t letter) {
    wchar_t root[] = L"X:\\";
    root[0] = letter;
    wchar_t label[MAX_PATH]{};
    if (!GetVolumeInformationW(root, label, MAX_PATH, nullptr, nullptr, nullptr, nullptr, 0)) {
        return {};
    }
    return wideToUtf8(label);
}

char firstDriveLetter(DWORD mask) {
    for (int i = 0; i < 26; ++i) {
        if ((mask & (1u << i)) != 0) {
            return static_cast<char>('A' + i);
        }
    }
    return '\0';
}

struct WindowState {
    WindowsVolumeMonitor* monitor = nullptr;
    VolumeMonitor::EventCallback callback;
    std::function<void()> onLock;
    std::function<void()> onRemount;
    std::function<std::string(const std::string&, char, std::uint64_t&, bool)> assignId;
};

LRESULT CALLBACK monitorWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* state = reinterpret_cast<WindowState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        const auto* cs = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        return TRUE;
    }
    if (msg == WM_DEVICECHANGE && state != nullptr && state->callback) {
        const auto* hdr = reinterpret_cast<const DEV_BROADCAST_HDR*>(lParam);
        if (hdr != nullptr && hdr->dbch_devicetype == DBT_DEVTYP_VOLUME) {
            const auto* vol = reinterpret_cast<const DEV_BROADCAST_VOLUME*>(lParam);
            const char letter = firstDriveLetter(vol->dbcv_unitmask);
            if (letter != '\0') {
                const wchar_t wletter = static_cast<wchar_t>(letter);
                if (wParam == DBT_DEVICEARRIVAL) {
                    if (isDriveUsb(wletter)) {
                        std::uint64_t gen = 0;
                        const std::string id = state->assignId(queryVolumeGuid(wletter), letter, gen, true);
                        VolumeDescriptor desc;
                        desc.volumeId = id;
                        desc.generation = gen;
                        desc.mountRoot = std::string(1, letter) + ":\\";
                        desc.label = queryVolumeLabel(wletter);
                        desc.isUsb = true;
                        desc.isWritable = isDriveWritable(wletter);
                        state->callback(VolumeEvent{VolumeEventKind::arrived, std::move(desc)});
                    }
                } else if (wParam == DBT_DEVICEREMOVECOMPLETE || wParam == DBT_DEVICEQUERYREMOVE) {
                    std::uint64_t gen = 0;
                    const std::string id = state->assignId({}, letter, gen, false);
                    VolumeDescriptor desc;
                    desc.volumeId = id;
                    desc.generation = gen;
                    desc.mountRoot = std::string(1, letter) + ":\\";
                    desc.isUsb = true;
                    state->callback(VolumeEvent{VolumeEventKind::removed, std::move(desc)});
                }
            }
        }
        return TRUE;
    }
    if (msg == RegisterWindowMessageW(L"dezed-lock-mounts-v1") && state && state->onLock) {
        state->onLock();
        return 1;
    }
    if (msg == RegisterWindowMessageW(L"dezed-remount-v1") && state && state->onRemount) {
        state->onRemount();
        return 1;
    }
    if (msg == WM_QUERYENDSESSION) {
        return TRUE;
    }
    if (msg == WM_CLOSE || (msg == WM_ENDSESSION && wParam)) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

WindowsVolumeMonitor::WindowsVolumeMonitor(std::function<void()> onLock, std::function<void()> onRemount)
    : onLock_(std::move(onLock)), onRemount_(std::move(onRemount)) {}

WindowsVolumeMonitor::~WindowsVolumeMonitor() {
    stop();
}

std::string WindowsVolumeMonitor::assignIdentity(const std::string& guid, char driveLetter,
                                                 std::uint64_t& generation, bool isArrival) {
    std::lock_guard lock(mutex_);
    std::string id = guid.empty() ? (std::string("drive:") + driveLetter) : guid;
    if (isArrival) {
        generation = ++idGeneration_[id];
        letterToId_[driveLetter] = id;
    } else {
        if (const auto it = letterToId_.find(driveLetter); it != letterToId_.end()) {
            id = it->second;
            letterToId_.erase(it);
        }
        auto& gen = idGeneration_[id];
        if (gen == 0) {
            gen = 1;
        }
        generation = gen;
    }
    return id;
}

std::vector<VolumeDescriptor> WindowsVolumeMonitor::enumerateInitial() {
    std::vector<VolumeDescriptor> result;
    const DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if ((mask & (1u << i)) == 0) {
            continue;
        }
        const char letter = static_cast<char>('A' + i);
        const wchar_t wletter = static_cast<wchar_t>(letter);
        wchar_t root[] = L"X:\\";
        root[0] = wletter;
        const UINT driveType = GetDriveTypeW(root);
        if (driveType != DRIVE_REMOVABLE && driveType != DRIVE_FIXED) {
            continue;
        }
        if (!isDriveUsb(wletter)) {
            continue;
        }
        std::uint64_t gen = 0;
        const std::string id = assignIdentity(queryVolumeGuid(wletter), letter, gen, true);
        result.push_back(VolumeDescriptor{
            .volumeId = id,
            .generation = gen,
            .mountRoot = std::string(1, letter) + ":\\",
            .label = queryVolumeLabel(wletter),
            .isUsb = true,
            .isWritable = isDriveWritable(wletter),
        });
    }
    return result;
}

bool WindowsVolumeMonitor::start(EventCallback onEvent) {
    if (running_.exchange(true)) {
        return true;
    }
    onEvent_ = std::move(onEvent);
    HANDLE readyEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!readyEvent) {
        running_.store(false);
        return false;
    }

    messageThread_ = std::thread([this, readyEvent] {
        WindowState state{
            .monitor = this,
            .callback = onEvent_,
            .onLock = onLock_,
            .onRemount = onRemount_,
            .assignId = [this](const std::string& guid, char letter, std::uint64_t& gen, bool isArrival) {
                return assignIdentity(guid, letter, gen, isArrival);
            },
        };
        WNDCLASSW wc{};
        wc.lpfnWndProc = monitorWndProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.lpszClassName = kMonitorWindowClass;
        RegisterClassW(&wc);

        HWND hwnd = CreateWindowExW(0, kMonitorWindowClass, L"", 0, 0, 0, 0, 0,
                                    nullptr, nullptr, wc.hInstance, &state);
        {
            std::lock_guard lock(mutex_);
            hwnd_ = hwnd;
            threadId_ = GetCurrentThreadId();
        }
        SetEvent(readyEvent);
        if (!hwnd) {
            return;
        }
        MSG msg;
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        DestroyWindow(hwnd);
        {
            std::lock_guard lock(mutex_);
            hwnd_ = nullptr;
        }
    });

    WaitForSingleObject(readyEvent, INFINITE);
    CloseHandle(readyEvent);
    std::lock_guard lock(mutex_);
    if (!hwnd_) {
        running_.store(false);
        if (messageThread_.joinable()) {
            messageThread_.join();
        }
        return false;
    }
    return true;
}

void WindowsVolumeMonitor::stop() {
    if (!running_.exchange(false)) {
        return;
    }
    HWND hwnd = nullptr;
    {
        std::lock_guard lock(mutex_);
        hwnd = static_cast<HWND>(hwnd_);
    }
    if (hwnd) {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
    if (messageThread_.joinable()) {
        messageThread_.join();
    }
}

} // namespace dezed::daemon
