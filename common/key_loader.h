#ifndef KEY_LOADER_H
#define KEY_LOADER_H

#include "crypto_utils.h"
#include <string>
#include <fstream>
#include <stdexcept>

namespace keyloader {

/**
 * Load a private key from a binary file
 */
inline crypto::PrivateKey loadPrivateKey(const std::string& filename) {
    std::ifstream file(filename, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Failed to open private key file: " + filename);
    }
    
    crypto::PrivateKey key;
    file.read(reinterpret_cast<char*>(key.data()), key.size());
    
    if (file.gcount() != static_cast<std::streamsize>(key.size())) {
        throw std::runtime_error("Invalid private key file size: " + filename);
    }
    
    return key;
}

/**
 * Load a public key from a binary file
 */
inline crypto::PublicKey loadPublicKey(const std::string& filename) {
    std::ifstream file(filename, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Failed to open public key file: " + filename);
    }
    
    crypto::PublicKey key;
    file.read(reinterpret_cast<char*>(key.data()), key.size());
    
    if (file.gcount() != static_cast<std::streamsize>(key.size())) {
        throw std::runtime_error("Invalid public key file size: " + filename);
    }
    
    return key;
}

} // namespace keyloader

#endif // KEY_LOADER_H
