#ifndef ENCRYPTED_VAULT_APP_ENCRYPTMODULE_H
#define ENCRYPTED_VAULT_APP_ENCRYPTMODULE_H

#include <string>
#include <vector>
#include <cstddef>

//
// Declares the Encryptor class used for file encryption and decryption
// The class takes a file password, derives an AES key, and handles IVs and padding
//
class Encryptor {

public:

    // AES block size in bytes
    static constexpr std::size_t BLOCK_SIZE_16 = 16;

    // AES-256 key size in bytes
    static constexpr std::size_t KEY_SIZE_32 = 32;

    // Constructor that derives an AES key from a password
    explicit Encryptor(const std::string& password);

    // Encrypts plaintext bytes and returns IV appended to ciphertext in one vector.
    std::vector<unsigned char> encryptFunction(const std::vector<unsigned char>& plaintext) const;

    // Decrypts IV + ciphertext bytes and returns the plaintext
    std::vector<unsigned char> decryptFunction(const std::vector<unsigned char>& iv_ciphertext) const;

    // Reads a file, encrypts its bytes, and writes the encrypted result to outputPath.
    // Returns true if the file was encrypted and written successfully.
    bool encryptFile(const std::string& inputPath, const std::string& outputPath) const;

    // Reads an encrypted file, decrypts its bytes, and writes the plaintext to outputPath.
    // Returns true if the file was decrypted and written successfully.
    bool decryptFile(const std::string& inputPath, const std::string& outputPath) const;

private:

    // The AES key derived from the file password
    std::vector<unsigned char> key;

    // Derives a 32 byte key from the password string
    static std::vector<unsigned char> deriveKey(const std::string& password);

    // Generates a random IV for AES encryption.
    static std::vector<unsigned char> generateIv();

    // Adds padding
    static std::vector<unsigned char> padMe(const std::vector<unsigned char>& data);

    // Removes padding
    static std::vector<unsigned char> unpadMe(const std::vector<unsigned char>& padded);
};

#endif //ENCRYPTED_VAULT_APP_ENCRYPTMODULE_H
