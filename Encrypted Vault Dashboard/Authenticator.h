#ifndef ENCRYPTED_VAULT_APP_AUTHENTICATOR_H
#define ENCRYPTED_VAULT_APP_AUTHENTICATOR_H
#include <string>
#include <cstdint>

//
// Stores and verifies a hash of the passwords used to unlock the vault and files
//


class Authenticator {

public:

    // Constructor that sets the auth file path and loads any existing hash from disk
    Authenticator();

    // Returns true if a stored hash currently exists
    // Set to true after initializing
    bool confirmInitialized() const;

    // Hashes the given password, stores it, and writes it to disk
    // Used the first time a user sets their login password
    // Returns true if the new hash was saved
    bool initialize(const std::string& password);

    // Hashes the given password and compares it with the stored hash
    // Returns false if no hash has been stored or the password does not match
    bool verifyHash(const std::string& password) const;

    // Verifies the old password and replaces the stored hash with a hash of the new password
    // Returns false if the old password is incorrect or saving the new hash fails
    bool changePassword(const std::string& oldPassword, const std::string& newPassword);


private:

    // Path to the file on disk that stores the hash
    std::string authFilePath;

    // The hash value of the current login password
    std::uint64_t storedHash;

    // Tracks if a hash has been set
    bool initialized;

    // Hashing algorithm
    static std::uint64_t hashPassword(const std::string& password);

    // Writes storedHash to authFilePath in binary
    bool save();

    // Reads a hash from authFilePath into storedHash
    bool load();

};

#endif //ENCRYPTED_VAULT_APP_AUTHENTICATOR_H
