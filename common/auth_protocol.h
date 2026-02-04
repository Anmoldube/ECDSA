#ifndef AUTH_PROTOCOL_H
#define AUTH_PROTOCOL_H

#include "crypto_utils.h"
#include <string>
#include <vector>
#include <cstdint>

namespace auth {

/**
 * AuthenticationData - Stores keys and identifiers for authentication
 */
struct AuthenticationData {
    crypto::PrivateKey privateKey;
    crypto::PublicKey publicKey;
    crypto::PublicKey peerPublicKey;
    std::string serialId;  // Client only
};

/**
 * AuthInit - First message from client
 */
struct AuthInitMessage {
    std::vector<uint8_t> serialId;
    crypto::Signature signature;
};

/**
 * AuthChallenge - Server's challenge message
 */
struct AuthChallengeMessage {
    crypto::RandomBytes randomValue;
    crypto::Signature signature;
};

/**
 * AuthResponse - Client's response to challenge
 */
struct AuthResponseMessage {
    crypto::Signature signature;
};

/**
 * ClientAuthenticator - Handles client-side authentication
 */
class ClientAuthenticator {
public:
    /**
     * Constructor
     * @param privKey Client's private key
     * @param pubKey Client's public key
     * @param serverPubKey Server's public key
     * @param serialId Client's serial ID
     */
    ClientAuthenticator(const crypto::PrivateKey& privKey,
                       const crypto::PublicKey& pubKey,
                       const crypto::PublicKey& serverPubKey,
                       const std::string& serialId);
    
    /**
     * Step 1: Create initial authentication message
     * Signs SHA256(serialId) with client private key
     */
    AuthInitMessage createInitMessage();
    
    /**
     * Step 4: Verify server's challenge and store random value
     * Verifies server signature on random value
     * @return true if verification successful
     */
    bool verifyChallenge(const AuthChallengeMessage& challenge);
    
    /**
     * Step 5: Create response to server's challenge
     * Signs the random value received from server
     */
    AuthResponseMessage createChallengeResponse();
    
    /**
     * Get the stored random value (for testing/debugging)
     */
    const crypto::RandomBytes& getRandomValue() const { return randomValue; }

private:
    AuthenticationData authData;
    crypto::RandomBytes randomValue;
    bool challengeVerified;
};

/**
 * ServerAuthenticator - Handles server-side authentication
 */
class ServerAuthenticator {
public:
    /**
     * Constructor
     * @param privKey Server's private key
     * @param pubKey Server's public key
     * @param clientPubKey Client's public key
     */
    ServerAuthenticator(const crypto::PrivateKey& privKey,
                       const crypto::PublicKey& pubKey,
                       const crypto::PublicKey& clientPubKey);
    
    /**
     * Step 2: Verify client's initial message
     * Verifies signature on SHA256(serialId)
     * @param initMsg Client's init message
     * @param outSerialId Output parameter for verified serial ID
     * @return true if verification successful
     */
    bool verifyInitMessage(const AuthInitMessage& initMsg, std::string& outSerialId);
    
    /**
     * Step 3: Create challenge message
     * Generates random value and signs it
     */
    AuthChallengeMessage createChallenge();
    
    /**
     * Step 6: Verify client's response to challenge
     * Verifies signature on the random value
     */
    bool verifyChallengeResponse(const AuthResponseMessage& response);
    
    /**
     * Get the stored random value (for testing/debugging)
     */
    const crypto::RandomBytes& getRandomValue() const { return randomValue; }

private:
    AuthenticationData authData;
    crypto::RandomBytes randomValue;
    bool challengeSent;
};

} // namespace auth

#endif // AUTH_PROTOCOL_H
