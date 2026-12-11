cmake_minimum_required(VERSION 3.16)
project(unlocker VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(UNLOCKER_BUILD_CLI       "Build command-line tool (unlocker)" ON)
option(UNLOCKER_BUILD_GUI       "Build desktop GUI (unlocker-gui / Unlocker.app)" ON)
option(UNLOCKER_BUILD_SHELL_EXT "Build Windows Explorer COM Shell Extension DLL" ON)
option(UNLOCKER_BUILD_TESTS     "Build integration test suite" ON)

# Header-only core library target
add_library(unlocker_core INTERFACE)
target_include_directories(unlocker_core INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_compile_features(unlocker_core INTERFACE cxx_std_20)

if(WIN32)
    target_compile_definitions(unlocker_core INTERFACE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(unlocker_core INTERFACE psapi advapi32 user32 shell32 ole32 ws2_32)
elseif(APPLE)
    find_library(PROC_LIB proc)
    if(PROC_LIB)
        target_link_libraries(unlocker_core INTERFACE ${PROC_LIB})
    endif()
    target_link_libraries(unlocker_core INTERFACE dl pthread)
elseif(UNIX)
    target_link_libraries(unlocker_core INTERFACE dl pthread)
endif()

if(MSVC)
    add_link_options($<$<CONFIG:Release>:/OPT:REF> $<$<CONFIG:Release>:/OPT:ICF> $<$<CONFIG:Release>:/DEBUG:NONE>)
elseif(APPLE)
    add_link_options($<$<CONFIG:Release>:-Wl,-dead_strip>)
elseif(UNIX)
    add_compile_options($<$<CONFIG:Release>:-ffunction-sections> $<$<CONFIG:Release>:-fdata-sections>)
    add_link_options($<$<CONFIG:Release>:-Wl,--gc-sections>)
endif()

# 1. Cross-platform CLI
if(UNLOCKER_BUILD_CLI)
    add_executable(unlocker src/cli/main.cpp)
    target_link_libraries(unlocker PRIVATE unlocker_core)
    if(MSVC)
        target_compile_options(unlocker PRIVATE /W4 /utf-8 /EHsc $<$<CONFIG:Release>:/O2;/Oi>)
    else()
        target_compile_options(unlocker PRIVATE -Wall -Wextra $<$<CONFIG:Release>:-O3>)
    endif()
endif()

# 2. Windows Explorer COM Shell Extension DLL
if(WIN32 AND UNLOCKER_BUILD_SHELL_EXT)
    add_library(unlocker_shell_ext SHARED
        src/shell_ext/unlocker_shell_ext.cpp
        src/shell_ext/unlocker_shell_ext.def
    )
    target_compile_definitions(unlocker_shell_ext PRIVATE UNICODE _UNICODE NOMINMAX)
    target_link_libraries(unlocker_shell_ext PRIVATE shell32 ole32 advapi32 user32)
    if(MSVC)
        target_compile_options(unlocker_shell_ext PRIVATE /W4 /utf-8 /EHsc $<$<CONFIG:Release>:/O2;/Oi>)
    endif()
endif()

# 3. Cross-platform Native Desktop GUI
if(UNLOCKER_BUILD_GUI)
    if(WIN32)
        add_executable(unlocker-gui WIN32
            src/gui/win32_gui.cpp
            src/gui/win32_gui.manifest
            src/gui/unlocker.rc
        )
        target_link_libraries(unlocker-gui PRIVATE unlocker_core comctl32 dwmapi shell32 ole32 user32 gdi32 d2d1)
        set_target_properties(unlocker-gui PROPERTIES
            LINK_FLAGS "/MANIFESTUAC:\"level='requireAdministrator' uiAccess='false'\""
        )
        if(MSVC)
            target_compile_options(unlocker-gui PRIVATE /W4 /utf-8 /EHsc $<$<CONFIG:Release>:/O2;/Oi>)
        endif()
    elseif(APPLE)
        enable_language(OBJCXX)
        add_executable(unlocker-gui MACOSX_BUNDLE
            src/gui/macos_gui.mm
        )
        set_target_properties(unlocker-gui PROPERTIES
            MACOSX_BUNDLE_INFO_PLIST "${CMAKE_CURRENT_SOURCE_DIR}/packaging/macos/Info.plist.in"
            OUTPUT_NAME "Unlocker"
        )
        find_library(COCOA_FRAMEWORK Cocoa REQUIRED)
        find_library(QUARTZCORE_FRAMEWORK QuartzCore REQUIRED)
        target_link_libraries(unlocker-gui PRIVATE unlocker_core ${COCOA_FRAMEWORK} ${QUARTZCORE_FRAMEWORK})
        target_compile_options(unlocker-gui PRIVATE -Wall -Wextra -fobjc-arc $<$<CONFIG:Release>:-O3>)
    elseif(UNIX)
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(GTK_WEBKIT QUIET gtk+-3.0 webkit2gtk-4.1)
            if(NOT GTK_WEBKIT_FOUND)
                pkg_check_modules(GTK_WEBKIT QUIET gtk+-3.0 webkit2gtk-4.0)
            endif()
        endif()
        add_executable(unlocker-gui src/gui/linux_gui.cpp)
        target_link_libraries(unlocker-gui PRIVATE unlocker_core)
        if(GTK_WEBKIT_FOUND)
            target_compile_definitions(unlocker-gui PRIVATE UNLOCKER_HAS_GTK_WEBKIT=1)
            target_include_directories(unlocker-gui PRIVATE ${GTK_WEBKIT_INCLUDE_DIRS})
            target_link_libraries(unlocker-gui PRIVATE ${GTK_WEBKIT_LIBRARIES})
        endif()
        target_compile_options(unlocker-gui PRIVATE -Wall -Wextra $<$<CONFIG:Release>:-O3>)
    endif()
endif()

# 4. Integration Tests
if(UNLOCKER_BUILD_TESTS)
    enable_testing()

    # Test helper shared library (used to test real remote DLL/.so/.dylib unloading!)
    add_library(unlocker_test_plugin SHARED tests/test_plugin.cpp)

    # Test helper process (holds real file handle / orphan MMF view / loaded DLL for cross-process testing!)
    add_executable(unlocker_test_holder tests/test_holder.cpp)
    if(WIN32)
        target_compile_definitions(unlocker_test_holder PRIVATE UNICODE _UNICODE NOMINMAX)
    else()
        target_link_libraries(unlocker_test_holder PRIVATE dl pthread)
    endif()

    add_executable(unlocker_tests tests/test_unlocker.cpp)
    target_link_libraries(unlocker_tests PRIVATE unlocker_core)
    target_compile_definitions(unlocker_tests PRIVATE
        UNLOCKER_TEST_HOLDER_PATH="$<TARGET_FILE:unlocker_test_holder>"
        UNLOCKER_TEST_PLUGIN_PATH="$<TARGET_FILE:unlocker_test_plugin>"
        UNLOCKER_CLI_PATH="$<TARGET_FILE:unlocker>"
    )
    if(MSVC)
        target_compile_options(unlocker_tests PRIVATE /W4 /utf-8 /EHsc)
    endif()
    add_test(NAME unlocker_integration_tests COMMAND unlocker_tests)
endif()
