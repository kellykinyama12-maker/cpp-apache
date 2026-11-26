cmake_minimum_required(VERSION 3.25)
project(cpp_apache VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(CA_BUILD_TESTS "Build unit tests" ON)
option(CA_WERROR "Treat warnings as errors" OFF)

# ---- cpp-quiche (QUIC, HTTP/3, TLS 1.3 for QUIC; AWS-LC) -------------------------
set(CA_QUICHE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../cpp-quiche" CACHE PATH "cpp-quiche source tree")
if(NOT EXISTS "${CA_QUICHE_DIR}/CMakeLists.txt")
  message(FATAL_ERROR "cpp-quiche not found at ${CA_QUICHE_DIR}")
endif()
set(CQ_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(CQ_BUILD_FUZZ OFF CACHE BOOL "" FORCE)
set(CQ_AWSLC_LIBSSL ON CACHE BOOL "" FORCE)  # HTTPS/1.1 uses AWS-LC's libssl
add_subdirectory("${CA_QUICHE_DIR}" cpp-quiche EXCLUDE_FROM_ALL)

set(CA_WARNINGS
  $<$<CXX_COMPILER_ID:GNU,Clang,AppleClang>:-Wall -Wextra -Wpedantic -Wshadow -Wnon-virtual-dtor -Wimplicit-fallthrough>
  $<$<CXX_COMPILER_ID:MSVC>:/W4 /permissive->)
if(CA_WERROR)
  list(APPEND CA_WARNINGS $<$<CXX_COMPILER_ID:GNU,Clang,AppleClang>:-Werror> $<$<CXX_COMPILER_ID:MSVC>:/WX>)
endif()

# ---- Library -------------------------------------------------------------------
add_library(ca STATIC
  src/config.cpp
  src/fsutil.cpp
  src/http.cpp
  src/log.cpp
  src/mime.cpp
  src/net.cpp
  src/pem.cpp
  src/resolver.cpp
  src/static_handler.cpp
  src/static_cache.cpp
  src/router.cpp
  src/reactor.cpp
  src/upstream.cpp
  src/proxy_handler.cpp
  src/child_process.cpp
  src/cgi.cpp
  src/script_handler.cpp
  src/cgi_handler.cpp
  src/fastcgi.cpp
  src/h1_parser.cpp
  src/h1_listener.cpp
  src/h3_listener.cpp
  src/tls_context.cpp
  src/server.cpp
  src/dispatch.cpp
)
target_include_directories(ca PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
find_package(Threads REQUIRED)
target_link_libraries(ca PUBLIC cq::cq ssl crypto Threads::Threads)
if(WIN32)
  target_link_libraries(ca PUBLIC ws2_32)
  # windows.h must not pull in wincrypt.h, whose X509_NAME and PKCS7_* macros
  # break AWS-LC's headers.
  target_compile_definitions(ca PUBLIC WIN32_LEAN_AND_MEAN NOCRYPT NOMINMAX)
endif()
target_compile_options(ca PRIVATE ${CA_WARNINGS})

function(ca_static_runtime target)
  if(MINGW)
    target_link_options(${target} PRIVATE -static)
  endif()
endfunction()

add_executable(cpp-apache src/main.cpp)
target_link_libraries(cpp-apache PRIVATE ca)
target_compile_options(cpp-apache PRIVATE ${CA_WARNINGS})
ca_static_runtime(cpp-apache)

# ---- Tests ---------------------------------------------------------------------
if(CA_BUILD_TESTS)
  enable_testing()
  set(CA_CATCH2_DIR "${CA_QUICHE_DIR}/third_party/catch2" CACHE PATH "Catch2 source tree")
  add_subdirectory("${CA_CATCH2_DIR}" third_party/catch2 EXCLUDE_FROM_ALL SYSTEM)
  add_executable(ca_tests
    tests/test_cgi.cpp
    tests/test_config.cpp
    tests/test_dispatch.cpp
    tests/test_h1.cpp
    tests/test_http.cpp
    tests/test_proxy.cpp
    tests/test_static.cpp
  )
  target_link_libraries(ca_tests PRIVATE ca Catch2::Catch2WithMain)
  target_compile_options(ca_tests PRIVATE ${CA_WARNINGS})
  ca_static_runtime(ca_tests)
  # A CGI program for the CGI handler tests.
  add_executable(ca_test_cgi tests/cgi_helper.cpp)
  ca_static_runtime(ca_test_cgi)
  add_dependencies(ca_tests ca_test_cgi)
  target_compile_definitions(ca_tests PRIVATE "CA_TEST_CGI=\"$<TARGET_FILE:ca_test_cgi>\"")
  list(APPEND CMAKE_MODULE_PATH "${CA_CATCH2_DIR}/extras")
  include(Catch)
  catch_discover_tests(ca_tests)

  # Interop: aioquic, headless Edge and h3spec (WSL) against cpp-apache;
  # needs a Python with aioquic and cryptography (see README).
  set(CA_INTEROP_PYTHON "" CACHE FILEPATH "Python with aioquic for the interop test")
  if(CA_INTEROP_PYTHON)
    add_test(NAME interop
             COMMAND "${CA_INTEROP_PYTHON}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/interop.py"
                     --server $<TARGET_FILE:cpp-apache>)
  endif()
endif()
