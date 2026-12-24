cmake_minimum_required(VERSION 3.20)
project(dezed LANGUAGES C CXX)

option(DEZED_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(DEZED_FUSE "Enable the Linux read-only ZoneCentral mount" OFF)
option(DEZED_DAEMON "Enable the desktop USB auto-mount daemon" OFF)
include(GNUInstallDirs)
find_program(GO_EXECUTABLE go REQUIRED)
find_package(Threads REQUIRED)

set(core_source "${CMAKE_CURRENT_SOURCE_DIR}/libs/zc_core")
set(core_archive "${CMAKE_CURRENT_BINARY_DIR}/libzc_core.a")
set(go_c_compiler "${CMAKE_C_COMPILER}")
set(go_build_options -buildvcs=false -mod=readonly -buildmode=c-archive)
if(DEZED_SANITIZERS)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        message(FATAL_ERROR "DEZED_SANITIZERS requires Linux and GCC or Clang")
    endif()
    list(APPEND go_build_options -asan)
    if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
        # Go's -asan option recognizes GCC by the name printed by --version.
        set(go_c_compiler "${CMAKE_CURRENT_BINARY_DIR}/gcc")
        file(CREATE_LINK "${CMAKE_C_COMPILER}" "${go_c_compiler}" SYMBOLIC)
    endif()
endif()

add_custom_command(
    OUTPUT "${core_archive}"
    BYPRODUCTS "${CMAKE_CURRENT_BINARY_DIR}/libzc_core.h"
    COMMAND "${CMAKE_COMMAND}" -E env GOWORK=off CGO_ENABLED=1 ${DEZED_GO_TARGET_ENV}
            "CC=${go_c_compiler}" "CXX=${CMAKE_CXX_COMPILER}"
            "${GO_EXECUTABLE}" build ${go_build_options} -o "${core_archive}" .
    DEPENDS "${core_source}/extract.go" "${core_source}/info.go" "${core_source}/zaf.go"
            "${core_source}/zone.go" "${core_source}/zone_extract.go" "${core_source}/include/zc_core.h"
            "${core_source}/zone_mount.go" "${core_source}/zone_read.go"
            "${core_source}/zone_read_unix.go" "${core_source}/zone_read_other.go"
            "${core_source}/go.mod" "${core_source}/go.sum"
    WORKING_DIRECTORY "${core_source}"
    VERBATIM
)
add_custom_target(zc_core_build DEPENDS "${core_archive}")
add_library(zc_core STATIC IMPORTED GLOBAL)
add_dependencies(zc_core zc_core_build)
set_target_properties(zc_core PROPERTIES IMPORTED_LOCATION "${core_archive}")
target_include_directories(zc_core INTERFACE "${core_source}/include")
target_link_libraries(zc_core INTERFACE Threads::Threads ${CMAKE_DL_LIBS})
if(WIN32)
    target_link_libraries(zc_core INTERFACE ws2_32 winmm ntdll)
endif()

add_executable(dezed apps/zc_cli/main.cpp apps/zc_cli/session.cpp)
target_compile_features(dezed PRIVATE cxx_std_20)
target_link_libraries(dezed PRIVATE zc_core Threads::Threads)
if(DEZED_FUSE)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "DEZED_FUSE requires Linux")
    endif()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(FUSE3 REQUIRED IMPORTED_TARGET fuse3>=3.2)
    target_sources(dezed PRIVATE apps/zc_fs/fuse_mount.cpp)
    target_include_directories(dezed PRIVATE apps/zc_fs)
    target_compile_definitions(dezed PRIVATE DEZED_FUSE)
    target_link_libraries(dezed PRIVATE PkgConfig::FUSE3)
endif()
if(WIN32)
    target_sources(dezed PRIVATE apps/zc_cli/session_ipc_win.cpp)
    target_link_libraries(dezed PRIVATE advapi32 user32)
elseif(UNIX)
    target_sources(dezed PRIVATE apps/zc_cli/session_ipc_unix.cpp)
endif()
if(MSVC)
    target_compile_options(dezed PRIVATE /W4)
else()
    target_compile_options(dezed PRIVATE -Wall -Wextra -Wpedantic)
endif()
if(MINGW)
    target_link_options(dezed PRIVATE -municode -static)
endif()
if(DEZED_SANITIZERS)
    target_compile_options(dezed PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(dezed PRIVATE -fsanitize=address,undefined)
endif()

install(TARGETS dezed RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

include(CTest)
if(BUILD_TESTING AND (NOT CMAKE_CROSSCOMPILING OR CMAKE_CROSSCOMPILING_EMULATOR))
    add_test(NAME cli_help COMMAND dezed --help)
    if(UNIX)
        find_package(Python3 3.9 QUIET COMPONENTS Interpreter)
        if(Python3_Interpreter_FOUND)
            add_test(NAME cli_extract
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/extract.py"
                        "$<TARGET_FILE:dezed>" "${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
            set_tests_properties(cli_extract PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
            add_test(NAME cli_session
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/session.py"
                        "$<TARGET_FILE:dezed>" "${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
            set_tests_properties(cli_session PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60
                ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1")
            if(DEZED_FUSE)
                add_test(NAME cli_mount
                    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/mount.py"
                            "$<TARGET_FILE:dezed>" "${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
                set_tests_properties(cli_mount PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60
                    ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1")
            endif()
        endif()
    endif()
endif()
