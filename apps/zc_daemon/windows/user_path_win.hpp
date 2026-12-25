#pragma once

#include <windows.h>
#include <string_view>

namespace dezed {
// The key must allow querying and setting values. Other PATH entries and the
// registry value type are preserved, including unexpanded environment variables.
bool editUserPath(HKEY key, std::wstring_view directory, bool add);
}
