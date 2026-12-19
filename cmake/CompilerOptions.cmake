# Warning, hardening and sanitizer options shared by every target.

function(ntfschk_set_options target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8 /Zc:__cplusplus /EHsc /sdl /guard:cf)
        target_link_options(${target} PRIVATE /guard:cf)
        # Shadow stacks (Intel CET) on x64.
        # The target architecture of the compiler, not of the build machine: a cross build for
        # ARM64 on an x64 machine must not get /CETCOMPAT.
        if(CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
            target_link_options(${target} PRIVATE /CETCOMPAT)
        endif()
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN)
        if(NTFSCHK_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${target} PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wnon-virtual-dtor
            -Wold-style-cast -Wcast-align -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion
            -Wimplicit-fallthrough -Wno-missing-field-initializers)
        if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
            target_compile_options(${target} PRIVATE -Wduplicated-cond -Wlogical-op)
        endif()
        if(NTFSCHK_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
        # Hardening (applies to release builds as well). Set every flag here, so that the binary does
        # not depend on the defaults of a distribution's compiler.
        target_compile_options(${target} PRIVATE -fstack-protector-strong -fstack-clash-protection
            $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=3> -D_GLIBCXX_ASSERTIONS)
        set_target_properties(${target} PROPERTIES POSITION_INDEPENDENT_CODE ON)
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
            target_compile_options(${target} PRIVATE -fcf-protection=full)
        endif()
        if(NOT APPLE AND NOT WIN32)
            target_link_options(${target} PRIVATE -Wl,-z,relro,-z,now -Wl,-z,noexecstack)
        endif()
        if(NTFSCHK_SANITIZERS)
            string(REPLACE ";" "," _san "${NTFSCHK_SANITIZERS}")
            target_compile_options(${target} PRIVATE -fsanitize=${_san} -fno-omit-frame-pointer -fno-sanitize-recover=all)
            target_link_options(${target} PRIVATE -fsanitize=${_san})
        endif()
        if(NTFSCHK_STATIC_RUNTIME AND NOT APPLE)
            target_link_options(${target} PRIVATE -static-libstdc++ -static-libgcc)
        endif()
    endif()
endfunction()
