#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "user_path_win.hpp"

#include <string>

namespace dezed {
namespace {
bool sameText(std::wstring_view left, std::wstring_view right) {
    return CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
                                right.data(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

} // namespace

bool editUserPath(HKEY key, std::wstring_view directory, bool add) {
    if (directory.empty() || directory.find(L';') != std::wstring_view::npos) {
        return false;
    }
    constexpr DWORD flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
    DWORD type = REG_EXPAND_SZ;
    DWORD bytes = 0;
    LONG status = RegGetValueW(key, nullptr, L"Path", flags, &type, nullptr, &bytes);
    std::wstring path;
    if (status == ERROR_SUCCESS) {
        if (bytes < sizeof(wchar_t) || bytes % sizeof(wchar_t) != 0) {
            return false;
        }
        path.resize(bytes / sizeof(wchar_t));
        if (RegGetValueW(key, nullptr, L"Path", flags, &type,
                         path.data(), &bytes) != ERROR_SUCCESS) {
            return false;
        }
        path.resize(bytes / sizeof(wchar_t) - 1);
    } else if (status != ERROR_FILE_NOT_FOUND) {
        return false;
    }

    std::wstring updated;
    bool found = false;
    bool first = true;
    if (!path.empty()) {
        for (std::size_t start = 0;;) {
            const auto end = path.find(L';', start);
            const std::wstring_view entry = std::wstring_view(path).substr(start, end - start);
            if (sameText(entry, directory)) {
                found = true;
            } else if (!add) {
                if (!first) {
                    updated += L';';
                }
                updated += entry;
                first = false;
            }
            if (end == std::wstring::npos) {
                break;
            }
            start = end + 1;
        }
    }
    if (found == add) {
        return true;
    }
    if (add) {
        updated = path;
        if (!updated.empty()) {
            updated += L';';
        }
        updated += directory;
    }
    if (RegSetKeyValueW(key, nullptr, L"Path", type, updated.c_str(),
                        static_cast<DWORD>((updated.size() + 1) * sizeof(wchar_t))) != ERROR_SUCCESS) {
        return false;
    }
    return true;
}

} // namespace dezed
