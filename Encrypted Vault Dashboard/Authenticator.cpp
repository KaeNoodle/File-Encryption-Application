#include "Authenticator.h"
#include <cstdint>
#include <fstream>

/* Implement the Authenticator class used to secure access to the files.
 *
 * Get the saved login
 * Hashing a string. Verify it. Swap it.
 * Persistence?
 *
 */

 // Load any existing hash file
Authenticator::Authenticator() : authFilePath("auth.bin"), storedHash(0), initialized(false) {
    load();
}

// Checks if a hash currently exists
bool Authenticator::confirmInitialized() const {
    return initialized;
}


// Initial hashing and write it to disk
bool Authenticator::initialize(const std::string& password) {

    storedHash = hashPassword(password);
    initialized = true;

    return save();
}


// Verify that a given password matches the stored hash
bool Authenticator::verifyHash(const std::string& password) const {
    if (!initialized) {
        return false;
    }

    // Hash the candidate password and compare with what we have
    return hashPassword(password) == storedHash;
}

// Change the password by taking the old and new password, comparing hash for difference and writing new hash over old hash.
bool Authenticator::changePassword(const std::string& oldPassword, const std::string& newPassword) {

    // If old password is wrong
    if (!verifyHash(oldPassword)) {
        return false;
    }

    // If correct, replace
    storedHash = hashPassword(newPassword);
    return save();
}


// Polynomial rolling hash function (Muiz, 2021).
std::uint64_t Authenticator::hashPassword(const std::string& password) {

    const std::uint64_t PRIME_CONST = 31;
    std::uint64_t hash_code = 0;
    std::uint64_t power = 1;

    // Loop over each character in range
    for (char c : password) {

        hash_code += static_cast<std::uint64_t>(c) * power;

        power *= PRIME_CONST;

    }

    return hash_code;
}

// Save the current storedHash to authFilePath
bool Authenticator::save() {

    // Open output stream in binary
    std::ofstream out(authFilePath, std::ios::binary);

    if (!out.is_open()) {
        return false;
    }

    // Write hash with reinterpret_cast
    out.write(reinterpret_cast<const char*>(&storedHash), sizeof(storedHash));


    return out.good();
}

// Load a hash from authFilePath into storedHash
bool Authenticator::load() {

    // Open input stream in binary
    std::ifstream in(authFilePath, std::ios::binary);

    if (!in.is_open()) {
        return false;
    }

    // Read into storedHash with reinterpret_cast
    in.read(reinterpret_cast<char*>(&storedHash), sizeof(storedHash));

    // Return how many bytes were read, valid hashs are 8 bytes
    if (in.gcount() == static_cast<std::streamsize>(sizeof(storedHash))) {
        initialized = true;
        return true;
    }

    return false;
}