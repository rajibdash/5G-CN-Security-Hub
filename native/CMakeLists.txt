# Author: Rajib Dash
# Description: Build the proxy, the UDM, the NRF, and the gate in C++, and their fuzz test.
cmake_minimum_required(VERSION 3.22)
project(sba_native CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
option(SANITIZE "Stop at memory errors and undefined behavior" OFF)
option(SANITIZE_THREADS "Stop when two threads use the same data without a lock" OFF)
option(FUZZ "Build the fuzz test (needs Clang with libFuzzer)" OFF)

find_package(OpenSSL 3.0 REQUIRED)
find_package(Threads REQUIRED)
find_path(NGHTTP2_INCLUDE nghttp2/nghttp2.h REQUIRED)
find_library(NGHTTP2_LIBRARY nghttp2 REQUIRED)
find_path(JSON_INCLUDE nlohmann/json.hpp REQUIRED)

add_library(sba STATIC src/text.cpp src/state.cpp src/crypto.cpp src/checks.cpp src/audit.cpp src/http2.cpp
  src/subscribers.cpp src/nrf.cpp src/services.cpp src/udm_service.cpp src/nrf_service.cpp
  src/agents.cpp src/gate.cpp src/gate_service.cpp src/gate_role.cpp)
target_include_directories(sba PUBLIC include)
target_include_directories(sba SYSTEM PUBLIC ${NGHTTP2_INCLUDE} ${JSON_INCLUDE})
target_link_libraries(sba PUBLIC OpenSSL::SSL OpenSSL::Crypto ${NGHTTP2_LIBRARY} Threads::Threads)
target_compile_options(sba PUBLIC -Wall -Wextra -Wpedantic -Wshadow -Wconversion
  -fstack-protector-strong)
if(SANITIZE)
  target_compile_options(sba PUBLIC -fsanitize=address,undefined -fno-sanitize-recover=all
    -fno-omit-frame-pointer)
  target_link_options(sba PUBLIC -fsanitize=address,undefined)
elseif(SANITIZE_THREADS)
  target_compile_options(sba PUBLIC -fsanitize=thread -fno-omit-frame-pointer -g)
  target_link_options(sba PUBLIC -fsanitize=thread)
else()
  # Some compilers already define it, and would warn about a second value.
  target_compile_options(sba PUBLIC
    "$<$<CONFIG:Release>:-U_FORTIFY_SOURCE;-D_FORTIFY_SOURCE=2>")
endif()

add_executable(sba-native src/main.cpp)
target_link_libraries(sba-native PRIVATE sba)

add_executable(sba-bench bench/bench.cpp)
target_link_libraries(sba-bench PRIVATE sba)

if(FUZZ)
  target_compile_options(sba PUBLIC -fsanitize=fuzzer-no-link)
  add_executable(sba-fuzz fuzz/fuzz.cpp)
  target_link_libraries(sba-fuzz PRIVATE sba -fsanitize=fuzzer)
endif()
