cmake_minimum_required(VERSION 3.16)

project(evidence-hasher
    VERSION 1.0.0
    DESCRIPTION "Independent digital forensics file and directory hashing utility"
    LANGUAGES C
)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(EH_STATIC_LINK "Statically link OpenSSL and zlib where supported" OFF)
option(EH_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer (GCC/Clang)" OFF)
option(EH_BUILD_TESTS "Build automated C unit tests" ON)

if(EH_STATIC_LINK)
    set(OPENSSL_USE_STATIC_LIBS ON)
    set(ZLIB_USE_STATIC_LIBS ON)
endif()

find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(Threads REQUIRED)

set(EH_CORE_SOURCES
    src/eh_types.c
    src/eh_platform.c
    src/eh_hash.c
    src/eh_walk.c
    src/eh_pool.c
    src/eh_duplicates.c
    src/eh_format.c
    src/eh_manifest.c
    src/eh_cli.c
)

add_library(eh_core STATIC ${EH_CORE_SOURCES})

target_include_directories(eh_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(eh_core PUBLIC
    OpenSSL::Crypto
    ZLIB::ZLIB
    Threads::Threads
)

if(WIN32)
    target_link_libraries(eh_core PUBLIC shell32)
    if(EH_STATIC_LINK OR MINGW)
        target_link_libraries(eh_core PUBLIC ws2_32 crypt32 bcrypt gdi32)
    endif()
    target_compile_definitions(eh_core PRIVATE _CRT_SECURE_NO_WARNINGS)
else()
    target_link_libraries(eh_core PUBLIC ${CMAKE_DL_LIBS})
endif()

# Strict compiler warnings across MSVC, GCC, and Clang
if(MSVC)
    target_compile_options(eh_core PRIVATE /W4 /utf-8)
else()
    target_compile_options(eh_core PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wshadow
        -Wformat=2
        -Wconversion
        -Wno-sign-conversion
    )
endif()

if(EH_ENABLE_SANITIZERS)
    if(MSVC)
        # /fsanitize=address conflicts with /RTC1 in MSVC Debug builds
        string(REGEX REPLACE "/RTC[^ ]*" "" CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG}")
        target_compile_options(eh_core PUBLIC /fsanitize=address)
    else()
        target_compile_options(eh_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer -g)
        target_link_options(eh_core PUBLIC -fsanitize=address,undefined)
    endif()
endif()

add_executable(evidence-hasher src/main.c)
target_link_libraries(evidence-hasher PRIVATE eh_core)

if(MSVC)
    target_compile_options(evidence-hasher PRIVATE /W4 /utf-8)
else()
    target_compile_options(evidence-hasher PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(EH_STATIC_LINK AND MINGW)
    target_link_options(evidence-hasher PRIVATE -static -static-libgcc)
elseif(EH_STATIC_LINK AND UNIX AND NOT APPLE)
    target_compile_options(eh_core PRIVATE -ffunction-sections -fdata-sections)
    target_link_options(evidence-hasher PRIVATE -Wl,--gc-sections -Wl,--as-needed)
endif()

if(EH_BUILD_TESTS)
    enable_testing()
    add_executable(eh_unit_tests tests/test_unit.c)
    target_link_libraries(eh_unit_tests PRIVATE eh_core)
    if(MSVC)
        target_compile_options(eh_unit_tests PRIVATE /W4 /utf-8)
    else()
        target_compile_options(eh_unit_tests PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME eh_unit_tests COMMAND eh_unit_tests)
endif()

install(TARGETS evidence-hasher RUNTIME DESTINATION bin)
