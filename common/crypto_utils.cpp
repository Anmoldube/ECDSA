#include "crypto_utils.h"
#include "secure_random.h"
#include <cstring>
#include <stdexcept>
#include <sstream>
#include <iomanip>

extern "C" {
    #include "ecdsa.h"
    #include "secp256k1.h"
    #include "sha2.h"
    #include "rand.h"
    #include "bignum.h"
}

namespace crypto {

// Static member initialization
CryptoUtils::ECCPoint CryptoUtils::cachedH;
bool CryptoUtils::hInitialized = false;

// ==================== Random Number Generation ====================

RandomBytes CryptoUtils::generateSecureRandom() {
    RandomBytes result;
    if (!SecureRandom::getRandomBytes(result.data(), 32)) {
        throw std::runtime_error("Failed to generate secure random bytes");
    }
    return result;
}

// ==================== Hashing ====================

Hash CryptoUtils::sha256(const std::vector<uint8_t>& data) {
    return sha256(data.data(), data.size());
}

Hash CryptoUtils::sha256(const uint8_t* data, size_t len) {
    Hash result;
    SHA256_CTX ctx;
    sha256_Init(&ctx);
    sha256_Update(&ctx, data, len);
    sha256_Final(&ctx, result.data());
    return result;
}

// ==================== Key Generation ====================

std::pair<PrivateKey, PublicKey> CryptoUtils::generateKeyPair() {
    PrivateKey privKey;
    PublicKey pubKey;
    
    // Generate cryptographically secure random private key
    if (!SecureRandom::getRandomBytes(privKey.data(), 32)) {
        throw std::runtime_error("Failed to generate secure random private key");
    }
    
    // Derive public key
    pubKey = derivePublicKey(privKey);
    
    return {privKey, pubKey};
}

PublicKey CryptoUtils::derivePublicKey(const PrivateKey& privKey) {
    PublicKey pubKey;
    
    // Compute public key using secp256k1
    ecdsa_get_public_key33(&secp256k1, privKey.data(), pubKey.data());
    
    return pubKey;
}

// ==================== ECDSA Signing and Verification ====================

Signature CryptoUtils::sign(const PrivateKey& privKey, const Hash& messageHash) {
    Signature sig;
    
    // Sign with secp256k1
    // ecdsa_sign params: curve, hasher, privkey, message, message_len, sig, pby, is_canonical
    if (ecdsa_sign(&secp256k1, HASHER_SHA2, privKey.data(), 
                   messageHash.data(), 32, sig.data(), nullptr, nullptr) != 0) {
        throw std::runtime_error("ECDSA signature generation failed");
    }
    
    return sig;
}

bool CryptoUtils::verify(const PublicKey& pubKey, const Hash& messageHash, 
                         const Signature& signature) {
    // Verify signature
    // ecdsa_verify params: curve, hasher, pubkey, sig, message, message_len
    return ecdsa_verify(&secp256k1, HASHER_SHA2, pubKey.data(), 
                       signature.data(), messageHash.data(), 32) == 0;
}

// ==================== ECC Point Operations ====================

CryptoUtils::ECCPoint::ECCPoint() {
    std::memset(&point, 0, sizeof(curve_point));
    point_set_infinity(&point);
}

CryptoUtils::ECCPoint::ECCPoint(const curve_point& p) : point(p) {}

std::vector<uint8_t> CryptoUtils::ECCPoint::toBytes() const {
    std::vector<uint8_t> result(33);
    
    // Check for point at infinity
    if (point_is_infinity(&point)) {
        // Return all zeros for infinity
        return result;
    }
    
    // Compress point: 0x02/0x03 prefix + x-coordinate
    if (bn_is_odd(&point.y)) {
        result[0] = 0x03;
    } else {
        result[0] = 0x02;
    }
    
    bn_write_be(&point.x, result.data() + 1);
    
    return result;
}

CryptoUtils::ECCPoint CryptoUtils::ECCPoint::fromBytes(const std::vector<uint8_t>& data) {
    return fromBytes(data.data(), data.size());
}

CryptoUtils::ECCPoint CryptoUtils::ECCPoint::fromBytes(const uint8_t* data, size_t len) {
    if (len != 33) {
        throw std::runtime_error("Invalid compressed point length");
    }
    
    ECCPoint result;
    
    // Check if all zeros (point at infinity)
    bool allZeros = true;
    for (size_t i = 0; i < 33; i++) {
        if (data[i] != 0) {
            allZeros = false;
            break;
        }
    }
    
    if (allZeros) {
        point_set_infinity(&result.point);
        return result;
    }
    
    // Decompress point
    uint8_t prefix = data[0];
    if (prefix != 0x02 && prefix != 0x03) {
        throw std::runtime_error("Invalid compressed point prefix");
    }
    
    // Read x-coordinate
    bn_read_be(data + 1, &result.point.x);
    
    // Recover y-coordinate
    if (!ecdsa_read_pubkey(&secp256k1, data, &result.point)) {
        throw std::runtime_error("Failed to decompress point");
    }
    
    return result;
}

bool CryptoUtils::ECCPoint::isInfinity() const {
    return point_is_infinity(&point);
}

// ==================== Generator Points ====================

CryptoUtils::ECCPoint CryptoUtils::getGenerator() {
    ECCPoint g;
    g.point = secp256k1.G;
    return g;
}

void CryptoUtils::initializeH() {
    if (hInitialized) return;
    
    // Create H by hashing G and mapping to curve
    ECCPoint g = getGenerator();
    std::vector<uint8_t> gBytes = g.toBytes();
    Hash hSeed = sha256(gBytes);
    
    // Use hash as x-coordinate and derive point
    // We'll create a deterministic point different from G
    std::vector<uint8_t> hCompressed(33);
    hCompressed[0] = 0x02;  // Even y-coordinate
    std::memcpy(hCompressed.data() + 1, hSeed.data(), 32);
    
    // Try to decompress, if fails, increment until valid
    for (int attempt = 0; attempt < 256; attempt++) {
        try {
            cachedH = ECCPoint::fromBytes(hCompressed);
            hInitialized = true;
            return;
        } catch (...) {
            // Increment x-coordinate
            hCompressed[32]++;
            if (hCompressed[32] == 0) {
                hCompressed[31]++;
            }
        }
    }
    
    throw std::runtime_error("Failed to initialize alternative generator H");
}

CryptoUtils::ECCPoint CryptoUtils::getAlternativeGenerator() {
    if (!hInitialized) {
        initializeH();
    }
    return cachedH;
}

// ==================== Scalar and Point Arithmetic ====================

CryptoUtils::ECCPoint CryptoUtils::scalarMultiply(const std::array<uint8_t, 32>& scalar, 
                                                   const ECCPoint& point) {
    ECCPoint result;
    
    // Convert scalar to bignum
    bignum256 k;
    bn_read_be(scalar.data(), &k);
    
    // Perform scalar multiplication
    point_multiply(&secp256k1, &k, &point.point, &result.point);
    
    return result;
}

CryptoUtils::ECCPoint CryptoUtils::pointAdd(const ECCPoint& point1, const ECCPoint& point2) {
    ECCPoint result;
    
    // Copy first point to result
    result.point = point1.point;
    
    // Add second point to result
    point_add(&secp256k1, &point2.point, &result.point);
    
    return result;
}

std::array<uint8_t, 32> CryptoUtils::scalarToBytes(uint64_t value) {
    std::array<uint8_t, 32> result = {0};
    
    // Convert to big-endian
    for (int i = 0; i < 8; i++) {
        result[31 - i] = (value >> (i * 8)) & 0xFF;
    }
    
    return result;
}

std::array<uint8_t, 32> CryptoUtils::scalarAdd(const std::array<uint8_t, 32>& a, 
                                                 const std::array<uint8_t, 32>& b) {
    bignum256 bn_a, bn_b, bn_result;
    
    bn_read_be(a.data(), &bn_a);
    bn_read_be(b.data(), &bn_b);
    
    // Add modulo curve order
    bn_addmod(&bn_a, &bn_b, &secp256k1.order);
    bn_copy(&bn_a, &bn_result);
    
    std::array<uint8_t, 32> result;
    bn_write_be(&bn_result, result.data());
    
    return result;
}

std::array<uint8_t, 32> CryptoUtils::scalarSubtract(const std::array<uint8_t, 32>& a, 
                                                      const std::array<uint8_t, 32>& b) {
    bignum256 bn_a, bn_b, bn_result;
    
    bn_read_be(a.data(), &bn_a);
    bn_read_be(b.data(), &bn_b);
    
    // Subtract modulo curve order
    bn_subtractmod(&bn_a, &bn_b, &bn_result, &secp256k1.order);
    
    std::array<uint8_t, 32> result;
    bn_write_be(&bn_result, result.data());
    
    return result;
}

std::array<uint8_t, 32> CryptoUtils::scalarNegate(const std::array<uint8_t, 32>& scalar) {
    bignum256 bn_scalar, bn_result;
    
    bn_read_be(scalar.data(), &bn_scalar);
    
    // Negate: result = order - scalar (mod order)
    bn_subtract(&secp256k1.order, &bn_scalar, &bn_result);
    
    std::array<uint8_t, 32> result;
    bn_write_be(&bn_result, result.data());
    
    return result;
}

} // namespace crypto
