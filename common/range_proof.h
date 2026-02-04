#ifndef RANGE_PROOF_H
#define RANGE_PROOF_H

#include "crypto_utils.h"
#include <array>
#include <vector>
#include <cstdint>

namespace rangeproof {

/**
 * RangeProofData - Contains all components of a zero-knowledge range proof
 */
struct RangeProofData {
    // The secret value x (kept private, not transmitted)
    uint64_t secret_x;
    
    // Range bounds
    uint64_t range_a;
    uint64_t range_b;
    uint32_t bit_length;
    
    // Sum of squares decomposition: x = x0² + x1² + x2² + x3²
    uint32_t x0, x1, x2, x3;
    
    // Blinding factors
    std::array<uint8_t, 32> r;   // Total blinding factor
    std::array<uint8_t, 32> r0;
    std::array<uint8_t, 32> r1;
    std::array<uint8_t, 32> r2;
    std::array<uint8_t, 32> r3;
    
    // Commitments
    crypto::CryptoUtils::ECCPoint C;      // C = x·G + r·H
    crypto::CryptoUtils::ECCPoint C0;     // C0 = (x0²)·G + r0·H
    crypto::CryptoUtils::ECCPoint C1;     // C1 = (x1²)·G + r1·H
    crypto::CryptoUtils::ECCPoint C2;     // C2 = (x2²)·G + r2·H
    crypto::CryptoUtils::ECCPoint C3;     // C3 = (x3²)·G + r3·H
    
    // Range proof components
    crypto::CryptoUtils::ECCPoint c_low;  // c_low = (x - a)·G + r·H
    crypto::CryptoUtils::ECCPoint c_high; // c_high = (b - x)·G - r·H
};

/**
 * RangeProofGenerator - Generates zero-knowledge range proofs
 */
class RangeProofGenerator {
public:
    /**
     * Generate a range proof for secret value x
     * 
     * @param x Secret value to prove is in range
     * @param bit_length Bit length n (range will be [0, 2^n - 1])
     * @return Complete range proof data
     */
    static RangeProofData generateProof(uint64_t x, uint32_t bit_length);
    
private:
    /**
     * Decompose x into sum of four squares: x = x0² + x1² + x2² + x3²
     * Uses Lagrange's four-square theorem
     */
    static std::array<uint32_t, 4> decomposeIntoSumOfSquares(uint64_t x);
    
    /**
     * Create Pedersen commitment: value·G + blinding·H
     */
    static crypto::CryptoUtils::ECCPoint createCommitment(
        uint64_t value,
        const std::array<uint8_t, 32>& blinding
    );
};

/**
 * RangeProofVerifier - Verifies zero-knowledge range proofs
 */
class RangeProofVerifier {
public:
    /**
     * Verify a range proof
     * 
     * @param proof The range proof to verify
     * @return true if proof is valid, false otherwise
     */
    static bool verifyProof(const RangeProofData& proof);
    
private:
    /**
     * Verify commitment consistency: C == C0 + C1 + C2 + C3
     */
    static bool verifyCommitmentSum(const RangeProofData& proof);
    
    /**
     * Verify range bounds: c_low + c_high == b·G
     */
    static bool verifyRangeBounds(const RangeProofData& proof);
    
    /**
     * Compare two ECC points for equality
     */
    static bool pointsEqual(const crypto::CryptoUtils::ECCPoint& p1,
                           const crypto::CryptoUtils::ECCPoint& p2);
};

/**
 * Serialization helpers for transmission
 */
struct SerializedRangeProof {
    std::vector<uint8_t> C;
    std::vector<uint8_t> C0;
    std::vector<uint8_t> C1;
    std::vector<uint8_t> C2;
    std::vector<uint8_t> C3;
    std::vector<uint8_t> c_low;
    std::vector<uint8_t> c_high;
    uint64_t range_a;
    uint64_t range_b;
    uint32_t bit_length;
    
    // Convert RangeProofData to serialized form
    static SerializedRangeProof serialize(const RangeProofData& proof);
    
    // Convert serialized form to RangeProofData
    static RangeProofData deserialize(const SerializedRangeProof& serialized);
};

} // namespace rangeproof

#endif // RANGE_PROOF_H
