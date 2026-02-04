#ifndef CRYPTO_UTILS_H
#define CRYPTO_UTILS_H

#include <vector>
#include <array>
#include <string>
#include <cstdint>

// Forward declarations for Trezor Crypto types
extern "C" {
    #include "ecdsa.h"
    #include "secp256k1.h"
    #include "sha2.h"
    #include "rand.h"
}

namespace crypto {

// Type aliases for clarity
using PrivateKey = std::array<uint8_t, 32>;
using PublicKey = std::array<uint8_t, 33>;  // Compressed format
using Signature = std::array<uint8_t, 64>;
using Hash = std::array<uint8_t, 32>;
using RandomBytes = std::array<uint8_t, 32>;

/**
 * CryptoUtils - Wrapper for Trezor Crypto library
 * Provides clean C++ interface for cryptographic operations
 */
class CryptoUtils {
public:
    /**
     * Generate a cryptographically secure random 32-byte value
     */
    static RandomBytes generateSecureRandom();
    
    /**
     * Compute SHA-256 hash of input data
     */
    static Hash sha256(const std::vector<uint8_t>& data);
    static Hash sha256(const uint8_t* data, size_t len);
    
    /**
     * Generate ECDSA key pair
     * Returns: (private_key, public_key)
     */
    static std::pair<PrivateKey, PublicKey> generateKeyPair();
    
    /**
     * Derive public key from private key
     */
    static PublicKey derivePublicKey(const PrivateKey& privKey);
    
    /**
     * Sign a message hash using ECDSA
     */
    static Signature sign(const PrivateKey& privKey, const Hash& messageHash);
    
    /**
     * Verify an ECDSA signature
     */
    static bool verify(const PublicKey& pubKey, const Hash& messageHash, const Signature& signature);
    
    /**
     * ECC Point operations for range proof
     */
    struct ECCPoint {
        curve_point point;  // Trezor Crypto curve_point
        
        ECCPoint();
        ECCPoint(const curve_point& p);
        
        // Serialize to compressed format (33 bytes)
        std::vector<uint8_t> toBytes() const;
        
        // Deserialize from compressed format
        static ECCPoint fromBytes(const std::vector<uint8_t>& data);
        static ECCPoint fromBytes(const uint8_t* data, size_t len);
        
        // Check if point is at infinity
        bool isInfinity() const;
    };
    
    /**
     * Get generator point G
     */
    static ECCPoint getGenerator();
    
    /**
     * Get alternative generator H (derived via hash-to-curve)
     * H is computed as hash(G) mapped to curve
     */
    static ECCPoint getAlternativeGenerator();
    
    /**
     * Scalar multiplication: scalar * point
     */
    static ECCPoint scalarMultiply(const std::array<uint8_t, 32>& scalar, const ECCPoint& point);
    
    /**
     * Point addition: point1 + point2
     */
    static ECCPoint pointAdd(const ECCPoint& point1, const ECCPoint& point2);
    
    /**
     * Scalar to bytes (big-endian)
     */
    static std::array<uint8_t, 32> scalarToBytes(uint64_t value);
    
    /**
     * Modular scalar addition for blinding factors
     */
    static std::array<uint8_t, 32> scalarAdd(const std::array<uint8_t, 32>& a, 
                                               const std::array<uint8_t, 32>& b);
    
    /**
     * Modular scalar subtraction
     */
    static std::array<uint8_t, 32> scalarSubtract(const std::array<uint8_t, 32>& a, 
                                                    const std::array<uint8_t, 32>& b);
    
    /**
     * Negate a scalar (useful for c_high computation)
     */
    static std::array<uint8_t, 32> scalarNegate(const std::array<uint8_t, 32>& scalar);

private:
    // Cached alternative generator H
    static ECCPoint cachedH;
    static bool hInitialized;
    
    // Initialize H on first use
    static void initializeH();
};

} // namespace crypto

#endif // CRYPTO_UTILS_H
