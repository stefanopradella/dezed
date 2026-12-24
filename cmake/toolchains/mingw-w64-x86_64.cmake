set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)

set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc-posix)
set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++-posix)

# cgo needs the same target as the C and C++ compilers.
set(DEZED_GO_TARGET_ENV GOOS=windows GOARCH=amd64)
