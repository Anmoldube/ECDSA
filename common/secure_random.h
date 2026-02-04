#ifndef SECURE_RANDOM_H
#define SECURE_RANDOM_H

#include <cstdint>
#include <cstddef>

namespace crypto {

/**
 * SecureRandom - Cross-platform cryptographically secure random number generator
 * 
 * Uses:
 * - Linux/Unix: /dev/urandom
 * - Windows: CryptGenRandom (CryptoAPI)
 * - macOS: /dev/urandom or arc4random_buf
 */
class SecureRandom {
public:
    /**
     * Initialize the secure random number generator
     * Must be called once before using getRandomBytes()
     */
    static void initialize();
    
    /**
     * Generate cryptographically secure random bytes
     * @param buffer Output buffer
     * @param length Number of bytes to generate
     * @return true on success, false on failure
     */
    static bool getRandomBytes(uint8_t* buffer, size_t length);
    
    /**
     * Cleanup resources (if any)
     */
    static void cleanup();
    
private:
    static bool initialized_;
    
#ifdef _WIN32
    static void* hCryptProv_;  // HCRYPTPROV handle
#else
    static int urandom_fd_;     // File descriptor for /dev/urandom
#endif
};

} // namespace crypto

#endif // SECURE_RANDOM_H
