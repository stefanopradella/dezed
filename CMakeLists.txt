cmake_minimum_required(VERSION 3.20)
project(dezed VERSION 1.1.0 LANGUAGES C CXX)

option(DEZED_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(DEZED_FUSE "Enable the Linux read-only ZoneCentral mount" OFF)
option(DEZED_DAEMON "Enable the desktop USB auto-mount daemon" OFF)
set(DEZED_WINFSP_DIR "" CACHE PATH "Path to WinFsp SDK directory containing inc/winfsp/winfsp.h")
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
            "${core_source}/zone_write.go"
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

add_library(dezed_common STATIC
    apps/zc_cli/session.cpp
    apps/zc_cli/ttl.cpp
    apps/zc_cli/daemon_config.cpp
    apps/zc_cli/zone_unlock.cpp
)
target_compile_features(dezed_common PUBLIC cxx_std_20)
target_include_directories(dezed_common PUBLIC apps/zc_cli)
target_link_libraries(dezed_common PUBLIC zc_core Threads::Threads)
if(WIN32)
    target_sources(dezed_common PRIVATE apps/zc_cli/session_ipc_win.cpp)
    target_link_libraries(dezed_common PUBLIC advapi32 user32)
elseif(UNIX)
    target_sources(dezed_common PRIVATE apps/zc_cli/session_ipc_unix.cpp)
endif()
if(MSVC)
    target_compile_options(dezed_common PRIVATE /W4)
else()
    target_compile_options(dezed_common PRIVATE -Wall -Wextra -Wpedantic)
endif()
if(DEZED_SANITIZERS)
    target_compile_options(dezed_common PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
endif()

add_library(dezed_daemon_core STATIC
    apps/zc_daemon/supervisor.cpp
    apps/zc_daemon/worker_ipc.cpp
    apps/zc_daemon/worker.cpp
)
target_compile_features(dezed_daemon_core PUBLIC cxx_std_20)
target_include_directories(dezed_daemon_core PUBLIC apps/zc_daemon)
target_link_libraries(dezed_daemon_core PUBLIC dezed_common)
if(MSVC)
    target_compile_options(dezed_daemon_core PRIVATE /W4)
else()
    target_compile_options(dezed_daemon_core PRIVATE -Wall -Wextra -Wpedantic)
endif()
if(DEZED_SANITIZERS)
    target_compile_options(dezed_daemon_core PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
endif()

add_executable(dezed apps/zc_cli/main.cpp)
target_compile_features(dezed PRIVATE cxx_std_20)
target_compile_definitions(dezed PRIVATE DEZED_VERSION="${PROJECT_VERSION}")
target_link_libraries(dezed PRIVATE dezed_common Threads::Threads)
if(WIN32)
    enable_language(RC)
    target_sources(dezed PRIVATE packaging/windows/app_icon.rc)
    target_include_directories(dezed PRIVATE packaging/windows)
endif()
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
if(DEZED_DAEMON)
    target_link_libraries(dezed PRIVATE dezed_daemon_core)
    target_compile_definitions(dezed PRIVATE DEZED_DAEMON)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        if(NOT DEZED_FUSE)
            message(FATAL_ERROR "DEZED_DAEMON on Linux requires DEZED_FUSE=ON")
        endif()
        find_package(PkgConfig REQUIRED)
        pkg_check_modules(GIO REQUIRED IMPORTED_TARGET gio-2.0 gio-unix-2.0)
        target_sources(dezed PRIVATE
            apps/zc_daemon/linux/gio_monitor.cpp
            apps/zc_daemon/linux/desktop_prompt.cpp
            apps/zc_daemon/linux/daemon_linux.cpp
            apps/zc_daemon/linux/daemon_control.cpp
        )
        target_link_libraries(dezed PRIVATE PkgConfig::GIO)
    elseif(WIN32)
        if(MSVC)
            target_link_options(dezed PRIVATE "/MANIFESTDEPENDENCY:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'")
        else()
            target_sources(dezed PRIVATE apps/zc_daemon/windows/visual_styles.rc)
        endif()
        add_executable(dezed-daemon WIN32 apps/zc_daemon/windows/launcher_win.cpp
            apps/zc_daemon/windows/user_path_win.cpp packaging/windows/app_icon.rc)
        target_include_directories(dezed-daemon PRIVATE packaging/windows)
        target_link_libraries(dezed-daemon PRIVATE advapi32 user32 shell32)
        target_compile_features(dezed-daemon PRIVATE cxx_std_20)
        if(MINGW)
            target_link_options(dezed-daemon PRIVATE -municode -static)
        endif()
        install(TARGETS dezed-daemon RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
        target_sources(dezed PRIVATE
            apps/zc_fs/drive_letter.cpp
            apps/zc_fs/winfsp_mount.cpp
            apps/zc_daemon/windows/volume_monitor_win.cpp
            apps/zc_daemon/windows/desktop_prompt_win.cpp
            apps/zc_daemon/windows/daemon_win.cpp
        )
        target_include_directories(dezed PRIVATE apps/zc_fs)
        target_link_libraries(dezed PRIVATE advapi32 user32 gdi32 setupapi shell32 ole32 uuid)
        if(DEZED_WINFSP_DIR AND EXISTS "${DEZED_WINFSP_DIR}/inc/winfsp/winfsp.h")
            target_include_directories(dezed PRIVATE "${DEZED_WINFSP_DIR}/inc")
            target_compile_definitions(dezed PRIVATE DEZED_WINFSP)
        endif()
    endif()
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
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE" "${CMAKE_CURRENT_SOURCE_DIR}/README.md"
        "${CMAKE_CURRENT_SOURCE_DIR}/THIRD_PARTY_NOTICES.txt"
        DESTINATION ${CMAKE_INSTALL_DOCDIR})
if(UNIX AND NOT APPLE AND DEZED_DAEMON)
    set(DEZED_EXEC_PATH "${CMAKE_INSTALL_FULL_BINDIR}/dezed")
    configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/packaging/linux/dezed-daemon.service.in"
        "${CMAKE_CURRENT_BINARY_DIR}/dezed-daemon.service"
        @ONLY
    )
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/dezed-daemon.service"
            DESTINATION "lib/systemd/user")
    set(dezed_app_id io.github.stefanopradella.dezed)
    install(FILES "packaging/linux/${dezed_app_id}.png"
            DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/256x256/apps")
    install(FILES "packaging/linux/${dezed_app_id}.png"
            DESTINATION "${CMAKE_INSTALL_DATADIR}/pixmaps" RENAME dezed.png)
    install(FILES "packaging/linux/${dezed_app_id}.metainfo.xml"
            DESTINATION "${CMAKE_INSTALL_DATADIR}/metainfo")
endif()

include(CTest)
if(BUILD_TESTING AND WIN32)
    add_executable(unit_user_path tests/unit/test_user_path_win.cpp
        apps/zc_daemon/windows/user_path_win.cpp)
    target_compile_features(unit_user_path PRIVATE cxx_std_20)
    target_include_directories(unit_user_path PRIVATE apps/zc_daemon/windows)
    target_link_libraries(unit_user_path PRIVATE advapi32)
    if(MINGW)
        target_link_options(unit_user_path PRIVATE -static)
    endif()
    if(NOT CMAKE_CROSSCOMPILING OR CMAKE_CROSSCOMPILING_EMULATOR)
        add_test(NAME unit_user_path COMMAND unit_user_path)
    endif()
endif()
if(BUILD_TESTING AND WIN32 AND DEZED_DAEMON AND DEZED_WINFSP_DIR)
    # Also build during cross compilation so this can be run on the Windows host.
    add_executable(unit_winfsp_mount tests/unit/test_winfsp_mount.cpp apps/zc_fs/drive_letter.cpp)
    target_compile_features(unit_winfsp_mount PRIVATE cxx_std_20)
    target_compile_definitions(unit_winfsp_mount PRIVATE DEZED_WINFSP)
    target_include_directories(unit_winfsp_mount PRIVATE apps/zc_fs "${DEZED_WINFSP_DIR}/inc")
    target_link_libraries(unit_winfsp_mount PRIVATE dezed_common)
    if(MINGW)
        target_link_options(unit_winfsp_mount PRIVATE -static)
    endif()
    if(NOT CMAKE_CROSSCOMPILING OR CMAKE_CROSSCOMPILING_EMULATOR)
        add_test(NAME unit_winfsp_mount COMMAND unit_winfsp_mount)
    endif()
endif()
if(BUILD_TESTING AND (NOT CMAKE_CROSSCOMPILING OR CMAKE_CROSSCOMPILING_EMULATOR))
    add_executable(unit_unlock_config tests/unit/test_unlock_config.cpp)
    target_link_libraries(unit_unlock_config PRIVATE dezed_common)
    if(DEZED_SANITIZERS)
        target_compile_options(unit_unlock_config PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(unit_unlock_config PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME unit_unlock_config COMMAND unit_unlock_config)

    add_executable(unit_supervisor tests/unit/test_supervisor.cpp)
    target_link_libraries(unit_supervisor PRIVATE dezed_daemon_core)
    if(DEZED_SANITIZERS)
        target_compile_options(unit_supervisor PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(unit_supervisor PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME unit_supervisor COMMAND unit_supervisor)

    add_executable(unit_drive_letter tests/unit/test_drive_letter.cpp apps/zc_fs/drive_letter.cpp)
    target_compile_features(unit_drive_letter PRIVATE cxx_std_20)
    target_include_directories(unit_drive_letter PRIVATE apps/zc_fs)
    if(DEZED_SANITIZERS)
        target_compile_options(unit_drive_letter PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(unit_drive_letter PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME unit_drive_letter COMMAND unit_drive_letter)

    add_test(NAME cli_help COMMAND dezed --help)
    add_test(NAME cli_version COMMAND dezed --version)
    set_tests_properties(cli_version PROPERTIES PASS_REGULAR_EXPRESSION "dezed ${PROJECT_VERSION}")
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
            if(DEZED_DAEMON AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
                add_executable(unit_linux_daemon tests/unit/test_linux_daemon.cpp
                    apps/zc_fs/fuse_mount.cpp
                    apps/zc_daemon/linux/desktop_prompt.cpp
                )
                target_include_directories(unit_linux_daemon PRIVATE apps/zc_fs apps/zc_daemon/linux)
                target_link_libraries(unit_linux_daemon PRIVATE dezed_daemon_core PkgConfig::FUSE3)
                if(DEZED_SANITIZERS)
                    target_compile_options(unit_linux_daemon PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
                    target_link_options(unit_linux_daemon PRIVATE -fsanitize=address,undefined)
                endif()
                add_test(NAME unit_linux_daemon COMMAND unit_linux_daemon)

                add_test(NAME daemon_linux
                    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/daemon_linux.py"
                            "$<TARGET_FILE:dezed>" "${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
                set_tests_properties(daemon_linux PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60
                    ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1")
            endif()
        endif()
    endif()
endif()
