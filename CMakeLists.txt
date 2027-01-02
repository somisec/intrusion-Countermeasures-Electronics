# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.25)

project(ice VERSION 0.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Build the C++ runtime into the program, so ice.exe runs on a clean PC or VM
# without installing anything first. The vcpkg triplet in CMakePresets.json
# (x64-windows-static) has to match this setting.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# Compiler settings for all our own targets. Libraries from vcpkg don't get them.
add_library(ice_flags INTERFACE)
if(MSVC)
    target_compile_options(ice_flags INTERFACE
        /W4          # show all useful warnings
        /WX          # every warning stops the build
        /permissive- # accept standard C++ only
        /utf-8       # source files are UTF-8
        /sdl         # extra security checks
        /guard:cf    # Control Flow Guard: makes it harder to hijack the program
    )
    target_link_options(ice_flags INTERFACE /guard:cf /CETCOMPAT)
else()
    target_compile_options(ice_flags INTERFACE
        -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Werror
    )
endif()

# Old programs with 32 bits need a DLL of their own. So apps/amsi/CMakeLists.txt builds this project
# once more, for another kind of processor and with nothing else in it.
option(ICE_ONLY_AMSI "Only build ice-amsi.dll" OFF)
if(ICE_ONLY_AMSI)
    add_subdirectory(apps)
    return()
endif()

# A fuzzer throws random data at a parser. It watches which parts of the code the
# data reaches, and that needs an extra setting for all of them.
option(ICE_FUZZ "Build the fuzzers. The preset linux-fuzz turns this on" OFF)
if(ICE_FUZZ)
    add_compile_options(-fsanitize=fuzzer-no-link)
    add_subdirectory(fuzz)
endif()

# The released version uses YARA-X to run rules. Without it, ICE still has its own
# rule engine, which knows less of the YARA language.
option(ICE_YARA_X "Build YARA-X into ICE. This needs Rust" ON)
if(ICE_YARA_X)
    add_subdirectory(third_party/yara-x)
    set(ice_version "${PROJECT_VERSION} with YARA-X ${YARA_X_VERSION}")
else()
    set(ice_version "${PROJECT_VERSION} without YARA-X")
endif()

enable_testing()

add_subdirectory(engine)
add_subdirectory(model)
add_subdirectory(rules)

# The engine and the rules also build on Linux, for the memory checks and for
# fuzzing. Everything else is Windows only.
if(WIN32)
    add_subdirectory(platform)
    add_subdirectory(apps)
endif()

add_subdirectory(tests)
