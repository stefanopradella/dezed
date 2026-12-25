#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>
#include "user_path_win.hpp"

#include <filesystem>
#include <string>

// A GUI-subsystem entry point prevents Windows from allocating a terminal at
// sign-in. The console CLI remains available for interactive commands.
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) {
        return 1;
    }
    if (argc != 1) {
        const bool add = argc == 3 && std::wstring_view(argv[1]) == L"--add-to-path";
        const bool remove = argc == 3 && std::wstring_view(argv[1]) == L"--remove-from-path";
        HKEY key = nullptr;
        bool ok = false;
        if ((add || remove) && RegCreateKeyExW(HKEY_CURRENT_USER, L"Environment", 0, nullptr,
                0, KEY_QUERY_VALUE | KEY_SET_VALUE, nullptr, &key, nullptr) == ERROR_SUCCESS) {
            ok = dezed::editUserPath(key, argv[2], add);
            RegCloseKey(key);
        }
        LocalFree(argv);
        if (ok) {
            DWORD_PTR result = 0;
            SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0,
                reinterpret_cast<LPARAM>(L"Environment"), SMTO_ABORTIFHUNG, 1000, &result);
        }
        return ok ? 0 : 1;
    }
    LocalFree(argv);
    std::wstring path(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (!length || length >= path.size()) {
        return 1;
    }
    path.resize(length);
    const auto exe = (std::filesystem::path(path).parent_path() / L"dezed.exe").wstring();
    std::wstring command = L"\"" + exe + L"\" --run-daemon";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) {
        return 1;
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return 0;
}
