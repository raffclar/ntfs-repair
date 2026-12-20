cmake_minimum_required(VERSION 3.28)

# The single source of the version number. Release tags must be "v" + this version.
project(ntfs-chkdsk
    VERSION 0.1.0
    DESCRIPTION "Portable NTFS consistency checker and repair tool"
    HOMEPAGE_URL "https://github.com/raffclar/ntfs-chkdsk"
    LANGUAGES CXX)

# Link executables as PIE when POSITION_INDEPENDENT_CODE is on.
include(CheckPIESupported)
check_pie_supported()

# CMake does not know a C++26 flag for MSVC yet, so a try_compile with CXX_STANDARD 26 fails there.
# MSVC gets /std:c++latest, which has the C++26 parts that it supports.
if(MSVC)
    add_compile_options(/std:c++latest)
else()
    set(CMAKE_CXX_STANDARD 26)
    set(CMAKE_CXX_STANDARD_REQUIRED ON)
endif()
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

option(NTFSCHK_BUILD_TESTS "Build the test suite" ON)
option(NTFSCHK_BUILD_FUZZERS "Build libFuzzer targets (Clang only)" OFF)
option(NTFSCHK_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(NTFSCHK_STATIC_RUNTIME "Link the C++ runtime statically (release builds)" OFF)
set(NTFSCHK_SANITIZERS "" CACHE STRING "Sanitizers to enable, e.g. address;undefined")

include(cmake/CompilerOptions.cmake)
include(cmake/Version.cmake)

find_package(CLI11 CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)

add_library(ntfscore STATIC
    src/core/core.cpp
    src/core/device.cpp
    src/core/partition.cpp
    src/core/boot.cpp
    src/core/fixup.cpp
    src/core/runlist.cpp
    src/core/record.cpp
    src/core/attrs.cpp
    src/core/upcase.cpp
    src/core/index.cpp
    src/core/security.cpp
    src/core/volume.cpp
    src/core/logfile.cpp
    src/core/findings.cpp
    src/core/checker.cpp
    src/core/writer.cpp
    src/core/format.cpp
    src/core/repair.cpp
    src/core/journal.cpp
    src/core/report.cpp
)
add_library(ntfschk::core ALIAS ntfscore)
target_include_directories(ntfscore PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated>)
target_link_libraries(ntfscore PUBLIC nlohmann_json::nlohmann_json)
ntfschk_set_options(ntfscore)
find_package(Threads REQUIRED)
target_link_libraries(ntfscore PUBLIC Threads::Threads)

add_executable(ntfs-chkdsk src/cli/main.cpp)
target_link_libraries(ntfs-chkdsk PRIVATE ntfschk::core CLI11::CLI11)
ntfschk_set_options(ntfs-chkdsk)

include(GNUInstallDirs)
install(TARGETS ntfs-chkdsk RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES README.md CHANGELOG.md LICENSE DESTINATION ${CMAKE_INSTALL_DOCDIR})
# The binary contains CLI11 (BSD-3-Clause) and nlohmann-json (MIT). Their licences ask for their
# notices in a binary package. vcpkg puts each notice in share/<port>/copyright.
if(DEFINED VCPKG_INSTALLED_DIR AND DEFINED VCPKG_TARGET_TRIPLET)
    foreach(port IN ITEMS cli11 nlohmann-json)
        set(notice "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/share/${port}/copyright")
        if(NOT EXISTS "${notice}")
            message(FATAL_ERROR "The licence notice of ${port} is missing: ${notice}")
        endif()
        install(FILES "${notice}" DESTINATION ${CMAKE_INSTALL_DOCDIR}/licenses RENAME "${port}.txt")
    endforeach()
endif()

if(NTFSCHK_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(NTFSCHK_BUILD_FUZZERS)
    if(NOT NTFSCHK_BUILD_TESTS)
        message(FATAL_ERROR "NTFSCHK_BUILD_FUZZERS needs NTFSCHK_BUILD_TESTS: fuzz_volume uses the test support library")
    endif()
    # libFuzzer needs coverage of the library code, not only of the small fuzz harness files.
    target_compile_options(ntfscore PRIVATE -fsanitize=fuzzer-no-link)
    target_link_options(ntfscore INTERFACE -fsanitize=fuzzer-no-link)
    add_subdirectory(fuzz)
endif()

set(CPACK_PACKAGE_NAME ntfs-chkdsk)
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION}${NTFSCHK_VERSION_SUFFIX})
set(CPACK_GENERATOR TGZ)
set(NTFSCHK_PACKAGE_OS linux)
if(WIN32)
    set(CPACK_GENERATOR ZIP)
    set(NTFSCHK_PACKAGE_OS windows)
endif()
set(CPACK_PACKAGE_FILE_NAME "ntfs-chkdsk-${CPACK_PACKAGE_VERSION}-${NTFSCHK_PACKAGE_OS}-x64")
set(CPACK_RESOURCE_FILE_README "${PROJECT_SOURCE_DIR}/README.md")
set(CPACK_RESOURCE_FILE_LICENSE "${PROJECT_SOURCE_DIR}/LICENSE")
include(CPack)
