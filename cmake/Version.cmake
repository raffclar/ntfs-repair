# Generates version.hpp from the project version and, when available, git metadata.

set(NTFSCHK_GIT_DESCRIBE "")
find_package(Git QUIET)
if(GIT_FOUND AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.git")
    execute_process(
        COMMAND ${GIT_EXECUTABLE} describe --tags --always --dirty
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
        OUTPUT_VARIABLE NTFSCHK_GIT_DESCRIBE
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
endif()
if(DEFINED ENV{NTFSCHK_VERSION_SUFFIX})
    set(NTFSCHK_VERSION_SUFFIX "$ENV{NTFSCHK_VERSION_SUFFIX}")
else()
    set(NTFSCHK_VERSION_SUFFIX "")
endif()
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/cmake/version.hpp.in ${CMAKE_CURRENT_BINARY_DIR}/generated/ntfs/version.hpp @ONLY)
