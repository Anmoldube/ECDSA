#include "secure_random.h"
#include <stdexcept>
#include <cstring>

#ifdef _WIN32
    #include <windows.h>
    #include <wincrypt.h>
#else
    #include <fcntl.h>
    #include <unistd.h>
    #include <sys/stat.h>
#endif

namespace crypto {

// Static member initialization
bool SecureRandom::initialized_ = false;

#ifdef _WIN32
void* SecureRandom::hCryptProv_ = nullptr;
#else
int SecureRandom::urandom_fd_ = -1;
#endif

void SecureRandom::initialize() {
    if (initialized_) {
        return;
    }
    
#ifdef _WIN32
    // Windows: Use CryptoAPI
    HCRYPTPROV hProv = 0;
    if (!CryptAcquireContextW(&hProv, nullptr, nullptr, 
                              PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
        throw std::runtime_error("Failed to acquire Windows crypto context");
    }
    hCryptProv_ = (void*)hProv;
#else
    // Unix/Linux/macOS: Use /dev/urandom
    urandom_fd_ = open("/dev/urandom", O_RDONLY);
    if (urandom_fd_ < 0) {
        throw std::runtime_error("Failed to open /dev/urandom");
    }
#endif
    
    initialized_ = true;
}

bool SecureRandom::getRandomBytes(uint8_t* buffer, size_t length) {
    if (!initialized_) {
        initialize();
    }
    
    if (buffer == nullptr || length == 0) {
        return false;
    }
    
#ifdef _WIN32
    // Windows: Use CryptGenRandom
    HCRYPTPROV hProv = (HCRYPTPROV)hCryptProv_;
    return CryptGenRandom(hProv, (DWORD)length, buffer) != 0;
#else
    // Unix/Linux/macOS: Read from /dev/urandom
    size_t totalRead = 0;
    while (totalRead < length) {
        ssize_t bytesRead = read(urandom_fd_, buffer + totalRead, length - totalRead);
        if (bytesRead < 0) {
            return false;
        }
        totalRead += bytesRead;
    }
    return true;
#endif
}

void SecureRandom::cleanup() {
    if (!initialized_) {
        return;
    }
    
#ifdef _WIN32
    if (hCryptProv_ != nullptr) {
        CryptReleaseContext((HCRYPTPROV)hCryptProv_, 0);
        hCryptProv_ = nullptr;
    }
#else
    if (urandom_fd_ >= 0) {
        close(urandom_fd_);
        urandom_fd_ = -1;
    }
#endif
    
    initialized_ = false;
}

} // namespace crypto
