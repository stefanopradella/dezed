#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "user_path_win.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

int main() {
    // Use a disposable key; never alter the account's actual environment.
    const auto name = L"Software\\dezed-path-test-" + std::to_wstring(GetCurrentProcessId());
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, name.c_str(), 0, nullptr, REG_OPTION_VOLATILE,
                       KEY_QUERY_VALUE | KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS) {
        return EXIT_FAILURE;
    }
    bool ok = true;
    const auto check = [&](const std::wstring& before, const wchar_t* directory, bool add,
                           const std::wstring& expected, DWORD type = REG_EXPAND_SZ) {
        bool passed = RegSetValueExW(key, L"Path", 0, type,
            reinterpret_cast<const BYTE*>(before.c_str()),
            static_cast<DWORD>((before.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
        passed = dezed::editUserPath(key, directory, add) && passed;
        DWORD actualType = 0;
        DWORD bytes = 0;
        passed = RegQueryValueExW(key, L"Path", nullptr, &actualType, nullptr, &bytes) == ERROR_SUCCESS && passed;
        std::wstring actual(bytes / sizeof(wchar_t), L'\0');
        passed = RegQueryValueExW(key, L"Path", nullptr, &actualType,
            reinterpret_cast<BYTE*>(actual.data()), &bytes) == ERROR_SUCCESS && passed;
        actual.resize(bytes ? bytes / sizeof(wchar_t) - 1 : 0);
        if (!passed || actual != expected || actualType != type) {
            std::cerr << "PATH case failed (add=" << add << ", length=" << before.size() << ")\n";
            ok = false;
        }
    };
    const std::wstring dir = L"C:\\Programs\\dezed";
    check(L"", dir.c_str(), true, dir);
    check(dir, dir.c_str(), false, L"");
    check(L"A;" + dir + L";B", dir.c_str(), false, L"A;B");
    check(dir + L";A", dir.c_str(), false, L"A");
    check(L"A;" + dir, dir.c_str(), false, L"A");
    check(L"A;" + dir + L";" + dir + L";B", dir.c_str(), false, L"A;B");
    check(L"A;C:\\PROGRAMS\\DEZED;B", dir.c_str(), false, L"A;B");
    check(L"A;;" + dir + L";;B;", dir.c_str(), false, L"A;;;B;");
    check(L"A;" + dir, dir.c_str(), true, L"A;" + dir);
    check(L"A;" + dir + L"-other", dir.c_str(), false, L"A;" + dir + L"-other");
    check(L"%USERPROFILE%\\bin;A", dir.c_str(), true, L"%USERPROFILE%\\bin;A;" + dir);
    check(L"A;" + dir, dir.c_str(), false, L"A", REG_SZ);
    const std::wstring longPath(5000, L'x');
    check(longPath, dir.c_str(), true, longPath + L";" + dir);
    check(longPath + L";" + dir, dir.c_str(), false, longPath);
    RegDeleteValueW(key, L"Path");
    ok = dezed::editUserPath(key, dir, false) && ok;
    ok = dezed::editUserPath(key, dir, true) && ok;
    ok = !dezed::editUserPath(key, L"", true) && ok;
    ok = !dezed::editUserPath(key, L"A;B", true) && ok;
    const BYTE binary[] = {1, 2, 3};
    ok = RegSetValueExW(key, L"Path", 0, REG_BINARY, binary, sizeof(binary)) == ERROR_SUCCESS && ok;
    ok = !dezed::editUserPath(key, dir, true) && ok;
    RegCloseKey(key);
    RegDeleteKeyW(HKEY_CURRENT_USER, name.c_str());
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
