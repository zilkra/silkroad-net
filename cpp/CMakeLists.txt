cmake_minimum_required(VERSION 3.16)
project(silkroad_net VERSION 0.1.0 LANGUAGES CXX)

# Tests are built by default only when this is the top-level project, so a parent project that
# pulls the library in with add_subdirectory does not build them.
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    set(_silkroad_net_top ON)
else()
    set(_silkroad_net_top OFF)
endif()
option(SILKROAD_NET_BUILD_TESTS "Build the silkroad_net tests" ${_silkroad_net_top})

find_package(Threads REQUIRED)

add_library(silkroad_net STATIC
    src/blowfish.cpp
    src/connector.cpp
    src/md5.cpp
    src/multipart.cpp
    src/packet.cpp
    src/sro_security.cpp
)
add_library(silkroad::net ALIAS silkroad_net)

target_include_directories(silkroad_net PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_compile_features(silkroad_net PUBLIC cxx_std_17)
set_target_properties(silkroad_net PROPERTIES CXX_EXTENSIONS OFF)
target_link_libraries(silkroad_net PUBLIC Threads::Threads)
if(WIN32)
    target_link_libraries(silkroad_net PUBLIC ws2_32 bcrypt)
endif()
if(MSVC)
    target_compile_options(silkroad_net PRIVATE /W3)
else()
    target_compile_options(silkroad_net PRIVATE -Wall -Wextra)
endif()

if(SILKROAD_NET_BUILD_TESTS)
    enable_testing()
    set(SILKROAD_NET_VECTORS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../vectors")
    foreach(t
        blowfish_tests md5_tests packet_tests
        net_log_tests connector_tests handshake_random_tests
        vectors_blowfish vectors_md5 vectors_handshake vectors_framing)
        add_executable(${t} tests/${t}.cpp)
        target_link_libraries(${t} PRIVATE silkroad::net)
        target_compile_definitions(${t} PRIVATE SILKROAD_VECTORS_DIR="${SILKROAD_NET_VECTORS_DIR}")
        if(MSVC)
            target_compile_options(${t} PRIVATE /W3)
        else()
            target_compile_options(${t} PRIVATE -Wall -Wextra)
        endif()
        add_test(NAME ${t} COMMAND ${t})
    endforeach()
endif()
