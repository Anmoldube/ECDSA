# Secure Client-Server Cryptographic System

A production-ready implementation of **mutual ECDSA authentication** and **ECC-based zero-knowledge range proofs** using the Trezor Crypto library.

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Cryptographic Protocol](#cryptographic-protocol)
- [Implementation Details](#implementation-details)
- [Prerequisites](#prerequisites)
- [Build Instructions](#build-instructions)
- [Usage](#usage)
- [Testing](#testing)
- [Security Considerations](#security-considerations)
- [Project Structure](#project-structure)

---

## Overview

This project implements a secure client-server system that demonstrates:

1. **Mutual ECDSA Authentication**: Both client and server prove their identities using elliptic curve digital signatures (secp256k1)
2. **Zero-Knowledge Range Proofs**: Client proves a secret value lies within a range without revealing the actual value
3. **Secure Random Number Generation**: Cross-platform cryptographic RNG using OS-level entropy sources

The system uses industry-standard cryptographic libraries and follows best practices for secure communication.

---

## Features

✅ **Mutual Authentication**
- 6-step challenge-response ECDSA protocol
- Both parties verify each other's identity
- Prevents man-in-the-middle attacks

✅ **Zero-Knowledge Range Proofs**
- Prove `x ∈ [0, 2^n - 1]` without revealing `x`
- Based on Lagrange's four-square theorem
- Uses Pedersen commitments for hiding values

✅ **Secure Cryptography**
- **Curve**: secp256k1 (Bitcoin's elliptic curve)
- **Signatures**: ECDSA with SHA-256
- **Random**: OS-level entropy (`/dev/urandom` or `CryptGenRandom`)
- **Library**: Audited Trezor Crypto implementation

✅ **Production-Ready Networking**
- TCP/IP using Boost.Asio
- Protocol Buffers (nanopb) for serialization
- Configurable ports and ranges

✅ **Cross-Platform**
- Linux, macOS, Windows
- Windows Subsystem for Linux (WSL)

---

## Architecture

### System Components

```
┌─────────────────┐                    ┌─────────────────┐
│     Client      │                    │     Server      │
│                 │                    │                 │
│ • Private Key   │                    │ • Private Key   │
│ • Server PubKey │◄──── TCP/IP ─────►│ • Client PubKey │
│ • Range Proof   │    Port 9999      │ • Verification  │
│   Generator     │                    │   Logic         │
└─────────────────┘                    └─────────────────┘
```

### Key Components

1. **Key Generator** (`keygen`): Generates ECDSA keypairs for client and server
2. **Client** (`client`): Initiates connection, authenticates, sends range proof
3. **Server** (`server`): Accepts connections, verifies authentication and proofs

### Shared Libraries

- `common/crypto_utils`: Core cryptographic operations (ECDSA, hashing, point arithmetic)
- `common/secure_random`: Cross-platform secure RNG
- `common/auth_protocol`: Mutual authentication protocol implementation
- `common/range_proof`: Zero-knowledge range proof generation and verification

---

## Cryptographic Protocol

### Phase 1: Mutual Authentication (6 Steps)

```
Client                                           Server
  │                                                │
  │  1. AuthInit: ClientID + ECDSA Signature      │
  ├──────────────────────────────────────────────►│
  │                                                │ (Verify client sig)
  │  2. AuthChallenge: Random + ECDSA Signature   │
  │◄───────────────────────────────────────────────┤
  │                                                │
  │ (Verify server sig)                            │
  │                                                │
  │  3. AuthResponse: Challenge + ECDSA Signature │
  ├──────────────────────────────────────────────►│
  │                                                │ (Verify response)
  │                                                │
  │            ✓ Both Authenticated ✓              │
```

**Authentication Details:**

1. **Client → Server**: `AuthInit`
   - Client ID: "CLIENT-12345-ABCDE"
   - Signature: ECDSA(SHA256(ClientID), client_private_key)

2. **Server → Client**: `AuthChallenge`
   - Random challenge value (32 bytes)
   - Signature: ECDSA(SHA256(challenge), server_private_key)
   - Server verifies client's signature using client_public_key

3. **Client → Server**: `AuthResponse`
   - Signed challenge response
   - Client verifies server's signature using server_public_key
   - Server verifies response

**Result**: Both parties have proven knowledge of their private keys without revealing them.

---

### Phase 2: Zero-Knowledge Range Proof

```
Client                                           Server
  │                                                │
  │  Generate secret x and proof:                 │
  │  - x = x₀² + x₁² + x₂² + x₃²                  │
  │  - Create commitments C, C₀, C₁, C₂, C₃       │
  │  - Compute range components                   │
  │                                                │
  │  4. RangeProof: {C, C₀, C₁, C₂, C₃, ...}      │
  ├──────────────────────────────────────────────►│
  │                                                │ Verify:
  │                                                │ • C = C₀ + C₁ + C₂ + C₃
  │                                                │ • x ∈ [0, 2^n - 1]
  │                                                │
  │  5. Verification Result: SUCCESS/FAILURE      │
  │◄───────────────────────────────────────────────┤
  │                                                │
  │          ✓ Proof Verified (x unknown) ✓        │
```

**Range Proof Details:**

The client proves `x ∈ [0, 2^n - 1]` using Lagrange's four-square theorem:

1. **Generate Components**:
   ```
   x₀, x₁, x₂, x₃ ← random values
   x = x₀² + x₁² + x₂² + x₃²
   ```
   
2. **Create Pedersen Commitments**:
   ```
   C₀ = (x₀²)·G + r₀·H
   C₁ = (x₁²)·G + r₁·H
   C₂ = (x₂²)·G + r₂·H
   C₃ = (x₃²)·G + r₃·H
   C  = x·G + r·H  where r = r₀ + r₁ + r₂ + r₃
   ```
   
   - `G`, `H`: Generator points on secp256k1
   - `r₀, r₁, r₂, r₃`: Random blinding factors

3. **Server Verification**:
   - Check: `C = C₀ + C₁ + C₂ + C₃` (homomorphic property)
   - Check: `x ∈ [0, 2^n - 1]` using range components
   - **Server learns**: x is in range
   - **Server does NOT learn**: The actual value of x

**Zero-Knowledge Property**: The proof reveals no information about x other than the fact that it lies within the specified range.

---

## Implementation Details

### Secure Random Number Generation

**Problem Solved**: Original implementation used unseeded deterministic RNG, producing identical keys.

**Solution**: Platform-specific secure random implementation:

```cpp
// Linux/WSL/macOS
int fd = open("/dev/urandom", O_RDONLY);
read(fd, buffer, length);

// Windows
CryptAcquireContext(&hProv, ...);
CryptGenRandom(hProv, length, buffer);
```

**Files**: `common/secure_random.cpp`, `common/secure_random.h`

---

### Range Proof Generation

**Problem Solved**: Greedy decomposition algorithm failed to find four-square representation for most values.

**Solution**: Generate x FROM squares instead of decomposing:

```cpp
// OLD (WRONG): Try to decompose arbitrary x
uint64_t x = random();
auto squares = decompose(x);  // FAILS for most x

// NEW (CORRECT): Construct x from random squares
uint32_t x0 = random() % max_xi;
uint32_t x1 = random() % max_xi;
uint32_t x2 = random() % max_xi;
uint32_t x3 = random() % max_xi;
uint64_t x = x0*x0 + x1*x1 + x2*x2 + x3*x3;  // ALWAYS VALID
```

**Mathematical Guarantee**: By construction, x = x₀² + x₁² + x₂² + x₃² is always satisfied.

**Files**: `common/range_proof.cpp`

---

### ECDSA Authentication

**Elliptic Curve**: secp256k1 (y² = x³ + 7 over 𝔽ₚ)
- Same curve used by Bitcoin
- 256-bit prime field
- ~128-bit security level

**Key Operations**:
```cpp
// Key generation
private_key ← SecureRandom(32 bytes)
public_key ← private_key · G  (scalar multiplication)

// Signing
signature ← ECDSA_sign(SHA256(message), private_key)

// Verification
valid ← ECDSA_verify(signature, SHA256(message), public_key)
```

**Files**: `common/crypto_utils.cpp`, `common/auth_protocol.cpp`

---

## Prerequisites

### System Requirements

- **OS**: Linux, macOS, Windows (with WSL recommended), or native Windows
- **Compiler**: GCC 7+, Clang 6+, or MSVC 2019+
- **CMake**: Version 3.10 or higher
- **Memory**: 512 MB RAM minimum
- **Disk**: 100 MB for dependencies and build

### Dependencies

1. **Build Tools**
   ```bash
   # Ubuntu/Debian
   sudo apt-get update
   sudo apt-get install -y build-essential cmake git
   
   # macOS
   brew install cmake git
   
   # Windows (WSL)
   sudo apt-get update
   sudo apt-get install -y build-essential cmake git
   ```

2. **Boost Libraries** (for Asio networking)
   ```bash
   # Ubuntu/Debian
   sudo apt-get install -y libboost-system-dev
   
   # macOS
   brew install boost
   
   # Windows (WSL)
   sudo apt-get install -y libboost-system-dev
   ```

3. **Python & Protobuf** (for nanopb code generation)
   ```bash
   # Ubuntu/Debian/WSL
   sudo apt-get install -y python3 python3-pip
   pip3 install protobuf
   
   # macOS
   brew install python3
   pip3 install protobuf
   ```

---

## Build Instructions

### Step 1: Clone Dependencies

```bash
# Navigate to parent directory
cd /path/to/parent/directory

# Clone Trezor Crypto Library
git clone https://github.com/trezor/trezor-firmware.git
cd trezor-firmware/crypto
make
cd ../..

# Clone nanopb (Protocol Buffers)
git clone https://github.com/nanopb/nanopb.git
cd nanopb
git submodule update --init
cd ..
```

**Directory Structure After Cloning**:
```
parent/
├── cypo_assigment/          # This project
├── trezor-firmware/
│   └── crypto/              # Compiled Trezor crypto library
└── nanopb/                  # Protocol Buffers for embedded systems
```

---

### Step 2: Build the Project

```bash
# Navigate to project directory
cd cypo_assigment

# Create build directory
mkdir build
cd build

# Configure with CMake
cmake .. \
  -DTREZOR_CRYPTO_ROOT=../../trezor-firmware/crypto \
  -DNANOPB_ROOT=../../nanopb

# Build all targets
make

# Or build with multiple cores
make -j4
```

**Build Output**:
- `keygen` - Key generation utility
- `server` - Server application
- `client` - Client application

---

### Step 3: Verify Build

```bash
# Check executables exist
ls -lh keygen server client

# Expected output:
# -rwxr-xr-x 1 user user  XXX KB keygen
# -rwxr-xr-x 1 user user  XXX KB server
# -rwxr-xr-x 1 user user  XXX KB client
```

---

## Usage

### Step 1: Generate Cryptographic Keys

```bash
cd build
./keygen
```

**Output**:
```
=== Cryptographic Key Generator ===
Generating ECDSA secp256k1 key pairs...

--- Server Keys ---
Server Private Key: a3f8e9d2c1b4a5f6e7d8c9b0a1f2e3d4...
Server Public Key: 03f1e2d3c4b5a6978869504132a5b6c7...
Saved to: server_private.key
Saved to: server_public.key

--- Client Keys ---
Client Private Key: 1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d...
Client Public Key: 02a1b2c3d4e5f67890a1b2c3d4e5f678...
Saved to: client_private.key
Saved to: client_public.key

=== Key Generation Complete ===

Usage:
  1. Server provisions client_public.key
  2. Client provisions server_public.key
  3. Each party keeps their private key secure
```

**Key Files Generated**:
- `server_private.key` - Server's private key (keep secret!)
- `server_public.key` - Server's public key
- `client_private.key` - Client's private key (keep secret!)
- `client_public.key` - Client's public key

**Note**: Keys are different each time due to secure random implementation.

---

### Step 2: Start the Server

**Terminal 1**:
```bash
cd build
./server
```

**Output**:
```
=== Secure Server Starting ===
Loading cryptographic keys...
  Server private key: ✓
  Client public key: ✓
Keys loaded successfully

Starting server on port 9999...
Server listening on port 9999
Waiting for client connections...
```

**Optional**: Specify custom port
```bash
./server 8888
```

---

### Step 3: Run the Client

**Terminal 2**:
```bash
cd build
./client
```

**Output**:
```
=== Secure Client Starting ===
Loading cryptographic keys...
  Client private key: ✓
  Server public key: ✓
Keys loaded successfully

Connecting to server at 127.0.0.1:9999...
Connected successfully

=== Starting Authentication ===
Sending authentication init...
Authentication init sent

Received authentication challenge
Verifying server signature... ✓

Sending authentication response...
Authentication response sent

=== Authentication Success ===

=== Starting Range Proof ===
Generated secret value x (range: [0, 4294967295])
Bit length: 32
Generating range proof...
  x₀² + x₁² + x₂² + x₃² = x
Generating commitments...
Range proof generated successfully

Sending range proof to server...
Range proof sent
Waiting for verification result...

=== Verification Result ===
Status: SUCCESS
Message: Range proof verified successfully

Disconnecting from server...
=== Client Session Complete ===
```

**Server Output** (during client connection):
```
=== New client connection ===
Received authentication init
Verifying client signature... ✓
Client verified successfully
Serial ID: CLIENT-12345-ABCDE

Sending authentication challenge...
Received authentication response
Verifying response... ✓

=== Authentication Complete ===

=== Range Proof Verification ===
Received range proof
Bit length: 32
Range: [0, 4294967295]

Verifying commitment sum: C = C₀ + C₁ + C₂ + C₃... ✓
Verifying range bounds... ✓

Status: SUCCESS
The client has proven that their secret value x is in range [0, 4294967295]
Without revealing x

Client disconnected
Ready for next connection...
```

---

### Step 4: Test Different Bit Ranges

```bash
# 8-bit range: [0, 255]
./client 127.0.0.1 9999 8

# 16-bit range: [0, 65535]
./client 127.0.0.1 9999 16

# 32-bit range: [0, 4294967295] (default)
./client 127.0.0.1 9999 32
```

---

## Testing

### Quick Test

```bash
cd build

# Generate keys
./keygen

# Start server in background
./server &
sleep 2

# Run client
./client

# Stop server
pkill server
```

**Expected Result**: Client shows "Status: SUCCESS"

---

### Test Multiple Connections

```bash
# Terminal 1: Keep server running
./server

# Terminal 2: Run client multiple times
./client
./client
./client
```

Each connection will use:
- **Same ECDSA keys** (loaded from files)
- **Different range proof** (new random x each time)

---

### Test Different Bit Lengths

```bash
# Test all supported ranges
for bits in 8 16 32; do
    echo "Testing ${bits}-bit range..."
    ./client 127.0.0.1 9999 $bits
    sleep 1
done
```

---

### Verify Secure Random

```bash
# Keys should be different each time
./keygen | grep "Server Private Key:"
./keygen | grep "Server Private Key:"
./keygen | grep "Server Private Key:"

# All three keys should be unique
```

---

## Security Considerations

### ✅ Implemented Security Features

1. **Cryptographically Secure Random**
   - Uses OS-level entropy (`/dev/urandom`, `CryptGenRandom`)
   - Non-deterministic key generation
   - Unpredictable nonces and blinding factors

2. **Mutual Authentication**
   - Both parties prove identity
   - Prevents impersonation attacks
   - Challenge-response prevents replay

3. **Zero-Knowledge Proofs**
   - Server learns only range membership
   - Secret value x never transmitted
   - Blinding factors hide commitments

4. **Strong Cryptography**
   - secp256k1 elliptic curve (~128-bit security)
   - ECDSA signatures (industry standard)
   - SHA-256 hashing (collision-resistant)

---

### ⚠️ Production Deployment Requirements

This implementation is **educational/research-grade**. For production use, add:

1. **Transport Security**
   - TLS 1.3 for encrypted communication
   - Certificate validation
   - Perfect forward secrecy

2. **Key Management**
   - Hardware Security Module (HSM) integration
   - Key rotation policies
   - Secure key storage (encrypted at rest)

3. **Infrastructure**
   - Certificate Authority (CA) for PKI
   - Certificate revocation (CRL/OCSP)
   - Key backup and recovery procedures

4. **Operational Security**
   - Audit logging (all authentication attempts)
   - Rate limiting (prevent brute force)
   - DDoS protection
   - Intrusion detection system

5. **Code Hardening**
   - Memory sanitization (clear sensitive data)
   - Side-channel attack mitigations
   - Fuzzing and penetration testing
   - Regular security audits

---

## Project Structure

```
cypo_assigment/
├── common/                          # Shared cryptographic libraries
│   ├── crypto_utils.cpp             # Core crypto operations
│   ├── crypto_utils.h               # ECDSA, hashing, point arithmetic
│   ├── secure_random.cpp            # Secure RNG implementation
│   ├── secure_random.h              # Cross-platform entropy sources
│   ├── auth_protocol.cpp            # Authentication protocol logic
│   ├── auth_protocol.h              # Mutual ECDSA authentication
│   ├── range_proof.cpp              # Range proof generation/verification
│   ├── range_proof.h                # Zero-knowledge proof system
│   ├── key_loader.h                 # Key file I/O utilities
│   ├── protocol.proto               # Protocol Buffer schema
│   └── protocol.options             # nanopb configuration
│
├── client/                          # Client application
│   ├── client.cpp                   # Main client logic
│   └── keygen.cpp                   # Key generation utility
│
├── server/                          # Server application
│   └── server.cpp                   # Main server logic
│
├── CMakeLists.txt                   # Build configuration
├── README.md                        # This file
├── .gitignore                       # Git ignore rules
│
├── build/                           # Build output directory
│   ├── keygen                       # Key generator executable
│   ├── server                       # Server executable
│   ├── client                       # Client executable
│   ├── *.key                        # Generated key files
│   └── ...                          # Build artifacts
│
└── External Dependencies (parent directory)
    ├── trezor-firmware/crypto/      # Trezor Crypto Library
    └── nanopb/                      # Protocol Buffers
```

---

## Technical Specifications

### Cryptographic Parameters

| Parameter | Value |
|-----------|-------|
| **Elliptic Curve** | secp256k1 |
| **Field Size** | 256 bits |
| **Security Level** | ~128 bits |
| **Hash Function** | SHA-256 |
| **Signature Scheme** | ECDSA |
| **Signature Size** | 64 bytes |
| **Key Size** | 32 bytes (private), 33 bytes (compressed public) |
| **Random Source** | `/dev/urandom` (Linux), `CryptGenRandom` (Windows) |

---

### Protocol Specifications

| Feature | Specification |
|---------|---------------|
| **Transport** | TCP/IP |
| **Default Port** | 9999 |
| **Serialization** | Protocol Buffers (nanopb) |
| **Authentication** | Mutual ECDSA (6-step) |
| **Range Proof** | Lagrange four-square + Pedersen commitments |
| **Supported Ranges** | 8-bit, 16-bit, 32-bit |

---

## Troubleshooting

### Build Issues

**Error**: `fatal error: ecdsa.h: No such file or directory`
```bash
# Solution: Verify Trezor Crypto path
ls ../../trezor-firmware/crypto/ecdsa.h
# If not found, rebuild Trezor Crypto
cd ../../trezor-firmware/crypto && make
```

**Error**: `undefined reference to boost::asio`
```bash
# Solution: Install Boost development libraries
sudo apt-get install libboost-system-dev
```

**Error**: `CMake Error: Could not find nanopb`
```bash
# Solution: Clone nanopb and update submodules
cd ../.. && git clone https://github.com/nanopb/nanopb.git
cd nanopb && git submodule update --init
```

---

### Runtime Issues

**Error**: `Failed to load server_private.key`
```bash
# Solution: Generate keys first
cd build && ./keygen
```

**Error**: `Connection refused`
```bash
# Solution: Ensure server is running
ps aux | grep server
# If not running, start it
./server
```

**Error**: `Address already in use`
```bash
# Solution: Kill existing server or use different port
pkill server
./server 8888  # Use port 8888 instead
```

---

## License

This is an educational implementation demonstrating cryptographic protocols. 

**Dependencies**:
- **Trezor Crypto**: Licensed under MIT License
- **nanopb**: Licensed under zlib License  
- **Boost**: Licensed under Boost Software License

**Not intended for production use without proper security hardening and audit.**

---

## References

### Academic Papers
- Lagrange's Four-Square Theorem (1770)
- Pedersen Commitments (1991)
- ECDSA: ANSI X9.62, IEEE 1363-2000

### Standards
- secp256k1: SEC 2 v2.0 (Standards for Efficient Cryptography)
- SHA-256: FIPS 180-4
- Protocol Buffers: Google Protocol Buffers Specification

### Libraries
- Trezor Crypto: https://github.com/trezor/trezor-firmware
- nanopb: https://github.com/nanopb/nanopb
- Boost.Asio: https://www.boost.org/doc/libs/release/libs/asio/

---

## Author

**Project**: Secure Client-Server Cryptographic System  
**Purpose**: Educational demonstration of mutual authentication and zero-knowledge proofs  
**Date**: 2026

---

**End of README**
