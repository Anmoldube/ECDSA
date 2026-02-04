#include "auth_protocol.h"
#include <stdexcept>
#include <cstring>

namespace auth {

// ==================== ClientAuthenticator Implementation ====================

ClientAuthenticator::ClientAuthenticator(const crypto::PrivateKey& privKey,
                                       const crypto::PublicKey& pubKey,
                                       const crypto::PublicKey& serverPubKey,
                                       const std::string& serialId)
    : challengeVerified(false) {
    authData.privateKey = privKey;
    authData.publicKey = pubKey;
    authData.peerPublicKey = serverPubKey;
    authData.serialId = serialId;
    
    // Initialize random value to zeros
    randomValue.fill(0);
}

AuthInitMessage ClientAuthenticator::createInitMessage() {
    AuthInitMessage msg;
    
    // Convert serial ID to bytes
    msg.serialId = std::vector<uint8_t>(authData.serialId.begin(), authData.serialId.end());
    
    // Hash the serial ID using SHA-256
    crypto::Hash serialIdHash = crypto::CryptoUtils::sha256(msg.serialId);
    
    // Sign the hash using client private key
    msg.signature = crypto::CryptoUtils::sign(authData.privateKey, serialIdHash);
    
    return msg;
}

bool ClientAuthenticator::verifyChallenge(const AuthChallengeMessage& challenge) {
    // Store the random value
    randomValue = challenge.randomValue;
    
    // Hash the random value
    crypto::Hash randomHash = crypto::CryptoUtils::sha256(
        challenge.randomValue.data(), 
        challenge.randomValue.size()
    );
    
    // Verify server's signature using server public key
    bool verified = crypto::CryptoUtils::verify(
        authData.peerPublicKey,
        randomHash,
        challenge.signature
    );
    
    if (verified) {
        challengeVerified = true;
    }
    
    return verified;
}

AuthResponseMessage ClientAuthenticator::createChallengeResponse() {
    if (!challengeVerified) {
        throw std::runtime_error("Cannot create response: challenge not verified");
    }
    
    AuthResponseMessage msg;
    
    // Hash the random value
    crypto::Hash randomHash = crypto::CryptoUtils::sha256(
        randomValue.data(),
        randomValue.size()
    );
    
    // Sign the hash using client private key
    msg.signature = crypto::CryptoUtils::sign(authData.privateKey, randomHash);
    
    return msg;
}

// ==================== ServerAuthenticator Implementation ====================

ServerAuthenticator::ServerAuthenticator(const crypto::PrivateKey& privKey,
                                       const crypto::PublicKey& pubKey,
                                       const crypto::PublicKey& clientPubKey)
    : challengeSent(false) {
    authData.privateKey = privKey;
    authData.publicKey = pubKey;
    authData.peerPublicKey = clientPubKey;
    
    // Initialize random value to zeros
    randomValue.fill(0);
}

bool ServerAuthenticator::verifyInitMessage(const AuthInitMessage& initMsg, 
                                           std::string& outSerialId) {
    // Extract serial ID
    outSerialId = std::string(initMsg.serialId.begin(), initMsg.serialId.end());
    
    // Hash the serial ID
    crypto::Hash serialIdHash = crypto::CryptoUtils::sha256(initMsg.serialId);
    
    // Verify signature using client public key
    bool verified = crypto::CryptoUtils::verify(
        authData.peerPublicKey,
        serialIdHash,
        initMsg.signature
    );
    
    return verified;
}

AuthChallengeMessage ServerAuthenticator::createChallenge() {
    AuthChallengeMessage msg;
    
    // Generate cryptographically secure random 32-byte value
    msg.randomValue = crypto::CryptoUtils::generateSecureRandom();
    
    // Store the random value for later verification
    randomValue = msg.randomValue;
    
    // Hash the random value
    crypto::Hash randomHash = crypto::CryptoUtils::sha256(
        msg.randomValue.data(),
        msg.randomValue.size()
    );
    
    // Sign the hash using server private key
    msg.signature = crypto::CryptoUtils::sign(authData.privateKey, randomHash);
    
    challengeSent = true;
    
    return msg;
}

bool ServerAuthenticator::verifyChallengeResponse(const AuthResponseMessage& response) {
    if (!challengeSent) {
        throw std::runtime_error("Cannot verify response: challenge not sent");
    }
    
    // Hash the random value
    crypto::Hash randomHash = crypto::CryptoUtils::sha256(
        randomValue.data(),
        randomValue.size()
    );
    
    // Verify client's signature using client public key
    bool verified = crypto::CryptoUtils::verify(
        authData.peerPublicKey,
        randomHash,
        response.signature
    );
    
    return verified;
}

} // namespace auth
