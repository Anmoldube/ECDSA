cmake_minimum_required(VERSION 3.15)
project(SecureCryptoSystem C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Find required packages
find_package(Boost REQUIRED COMPONENTS system)
find_package(Threads REQUIRED)

# Trezor Crypto library paths
if(NOT DEFINED TREZOR_CRYPTO_ROOT)
    set(TREZOR_CRYPTO_ROOT "${CMAKE_SOURCE_DIR}/../trezor-crypto" CACHE PATH "Path to trezor-crypto library")
endif()

# nanopb paths
if(NOT DEFINED NANOPB_ROOT)
    set(NANOPB_ROOT "${CMAKE_SOURCE_DIR}/../nanopb" CACHE PATH "Path to nanopb library")
endif()

# Include directories
include_directories(
    ${CMAKE_SOURCE_DIR}/common
    ${CMAKE_SOURCE_DIR}/client
    ${CMAKE_SOURCE_DIR}/server
    ${TREZOR_CRYPTO_ROOT}
    ${NANOPB_ROOT}
    ${Boost_INCLUDE_DIRS}
)

# Trezor Crypto library
add_library(trezor_crypto STATIC IMPORTED)
set_target_properties(trezor_crypto PROPERTIES
    IMPORTED_LOCATION "${TREZOR_CRYPTO_ROOT}/libtrezor-crypto.a"
)

# Generate nanopb files from protocol.proto
set(NANOPB_GENERATOR "${NANOPB_ROOT}/generator/nanopb_generator.py")
set(PROTO_FILE "${CMAKE_SOURCE_DIR}/common/protocol.proto")
set(PROTO_OUT_DIR "${CMAKE_SOURCE_DIR}/common")

# Custom command to generate nanopb files
add_custom_command(
    OUTPUT ${PROTO_OUT_DIR}/protocol.pb.c ${PROTO_OUT_DIR}/protocol.pb.h
    COMMAND python3 ${NANOPB_GENERATOR} -I${PROTO_OUT_DIR} ${PROTO_FILE}
    DEPENDS ${PROTO_FILE}
    WORKING_DIRECTORY ${PROTO_OUT_DIR}
    COMMENT "Generating nanopb files from protocol.proto"
)

# nanopb library
add_library(nanopb STATIC
    ${NANOPB_ROOT}/pb_common.c
    ${NANOPB_ROOT}/pb_encode.c
    ${NANOPB_ROOT}/pb_decode.c
)

# Protocol buffer generated files
add_library(protocol STATIC
    ${PROTO_OUT_DIR}/protocol.pb.c
    ${PROTO_OUT_DIR}/protocol.pb.h
)
target_link_libraries(protocol nanopb)

# Common library (shared between client and server)
add_library(common STATIC
    common/crypto_utils.cpp
    common/crypto_utils.h
    common/secure_random.cpp
    common/secure_random.h
    common/auth_protocol.cpp
    common/auth_protocol.h
    common/range_proof.cpp
    common/range_proof.h
    common/key_loader.h
)
target_link_libraries(common trezor_crypto)

# Server executable
add_executable(server
    server/server.cpp
)
target_link_libraries(server
    common
    protocol
    nanopb
    trezor_crypto
    ${Boost_LIBRARIES}
    Threads::Threads
)

# Client executable
add_executable(client
    client/client.cpp
)
target_link_libraries(client
    common
    protocol
    nanopb
    trezor_crypto
    ${Boost_LIBRARIES}
    Threads::Threads
)

# Key generation utility
add_executable(keygen
    client/keygen.cpp
)
target_link_libraries(keygen
    common
    trezor_crypto
)

# Installation
install(TARGETS server client keygen
    RUNTIME DESTINATION bin
)

# Print configuration info
message(STATUS "=== Configuration ===")
message(STATUS "Boost version: ${Boost_VERSION}")
message(STATUS "Boost libraries: ${Boost_LIBRARIES}")
message(STATUS "Trezor Crypto: ${TREZOR_CRYPTO_ROOT}")
message(STATUS "nanopb: ${NANOPB_ROOT}")
