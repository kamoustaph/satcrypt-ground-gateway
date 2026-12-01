cmake_minimum_required(VERSION 3.20)
project(SatCrypt VERSION 0.1.0 LANGUAGES CXX)

# --- C++17 strict, sans extensions GNU ------------------------------------
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)   # pour clang-tidy

option(SATCRYPT_BUILD_TESTS "Build unit tests" ON)

# Avertissements = erreurs (exigence : zéro warning)
add_library(satcrypt_warnings INTERFACE)
target_compile_options(satcrypt_warnings INTERFACE
    -Wall -Wextra -Wpedantic -Werror
    -Wconversion -Wsign-conversion -Wshadow)

# --- Dépendances -------------------------------------------------------------
find_package(OpenSSL 3.0 REQUIRED)

# --- Bibliothèque cœur -----------------------------------------------------
add_library(satcrypt_core
    cpp/src/frame.cpp
    cpp/src/crypto.cpp)
target_include_directories(satcrypt_core PUBLIC cpp/include)
target_link_libraries(satcrypt_core
    PUBLIC OpenSSL::Crypto
    PRIVATE satcrypt_warnings)

# --- Outil CLI -------------------------------------------------------------
add_executable(encode_frame cpp/tools/encode_frame.cpp)
target_link_libraries(encode_frame PRIVATE satcrypt_core satcrypt_warnings)

# --- Tests : GoogleTest installé (apt libgtest-dev), sinon téléchargé -------
if(SATCRYPT_BUILD_TESTS)
    find_package(GTest QUIET)
    if(NOT GTest_FOUND)
        include(FetchContent)
        FetchContent_Declare(googletest
            URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.tar.gz
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
        set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
        FetchContent_MakeAvailable(googletest)
    endif()

    enable_testing()
    add_executable(test_frame cpp/tests/test_frame.cpp)
    target_link_libraries(test_frame PRIVATE satcrypt_core satcrypt_warnings GTest::gtest_main)
    add_executable(test_crypto cpp/tests/test_crypto.cpp)
    target_link_libraries(test_crypto PRIVATE satcrypt_core satcrypt_warnings GTest::gtest_main)

    include(GoogleTest)
    gtest_discover_tests(test_frame)
    gtest_discover_tests(test_crypto NO_PRETTY_VALUES)
endif()
