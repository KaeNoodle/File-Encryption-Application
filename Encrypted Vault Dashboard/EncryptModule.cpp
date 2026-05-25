#include "EncryptModule.h"
#include "AES.h"
#include <fstream>
#include <random>

/*
 * Turn the user's password into key
 * Encrypt plaintext as bytes using an algorithm, IV generation, padding,
 * Decrypt ciphertext data and read/write encrypted files
 */

 // Compute the AES key from the password | Derives a 32-byte key from it
Encryptor::Encryptor(const std::string& password) : key(deriveKey(password)) {

}


std::vector<unsigned char> Encryptor::deriveKey(const std::string& password) {

    // A key set to 0
    std::vector<unsigned char> k(KEY_SIZE_32, 0);

    // XOR each password byte into the key, wraps around if password is longer than KEY_SIZE
    // i modulo the KEY_SIZE giving the division remainder
    // XOR's k[index] to password byte
    for (std::size_t i = 0; i < password.size(); ++i) {
        // static_cast converts char to unsigned char without compiler warnings
        k[i % KEY_SIZE_32] ^= static_cast<unsigned char>(password[i]);
    }

    return k;
}

// Generates 16 byte initialization vector (IV) for cipher block chaining
std::vector<unsigned char> Encryptor::generateIv() {

    // 128 bit IV (16 bytes)
    std::vector<unsigned char> iv(BLOCK_SIZE_16);

    // OS generated entropy
    std::random_device rd;

    // Random int generator
    std::uniform_int_distribution<int> dist(0, 255);

    // Loop fills each byte with a random value from the distribution
    for (std::size_t i = 0; i < BLOCK_SIZE_16; ++i) {

        iv[i] = static_cast<unsigned char>(dist(rd));
    }

    return iv;
}

// Padding data length
std::vector<unsigned char> Encryptor::padMe(const std::vector<unsigned char>& data) {

    // padding range of 1 to BLOCK_SIZE
    std::size_t pad_len = BLOCK_SIZE_16 - (data.size() % BLOCK_SIZE_16);

    // New vector for input data
    std::vector<unsigned char> padded = data;

    // Inserts count, value right after the last element
    padded.insert(padded.end(), pad_len, static_cast<unsigned char>(pad_len));

    return padded;
}

// Removes padding
std::vector<unsigned char> Encryptor::unpadMe(const std::vector<unsigned char>& padded) {

    if (padded.empty()) {
        return {};
    }

    // The last byte gives how many bytes of padding to strip
    unsigned char pad_len = padded.back();

    // Conforms padding size
    if (pad_len == 0 || pad_len > BLOCK_SIZE_16 || pad_len > padded.size()) {
        return {};
    }

    // Verify every padding byte equals pad_len
    for (std::size_t i = padded.size() - pad_len; i < padded.size(); ++i) {
        if (padded[i] != pad_len) {
            return {};
        }
    }

    // Return vector of padded length minus pad_len
    return std::vector<unsigned char>(padded.begin(), padded.end() - pad_len);
}

// Plaintext encryptor function
// Returns IV and ciphertext as one vector
std::vector<unsigned char> Encryptor::encryptFunction(const std::vector<unsigned char>& plaintext) const {

    // Generates IV
    auto iv = generateIv();

    // Pad the plaintext to be divisible
    auto padded = padMe(plaintext);


    // Key length 256 option in AES source file
    AES aes(AESKeyLength::AES_256);

    unsigned char* cipher = aes.EncryptCBC(padded.data(), static_cast<unsigned int>(padded.size()), key.data(), iv.data());

    // Output vector
    std::vector<unsigned char> output;

    // Preallocate space
    output.reserve(iv.size() + padded.size());

    // Append IV
    output.insert(output.end(), iv.begin(), iv.end());

    // Append ciphertext
    output.insert(output.end(), cipher, cipher + padded.size());

    // Memory management
    delete[] cipher;

    return output;
}

// Cyphertext decryptor function for decrypting a vector of cyphertext
// Returns plaintext vector
std::vector<unsigned char> Encryptor::decryptFunction(const std::vector<unsigned char>& iv_ciphertext) const {

    // Minimum of 1 IV and 1 block of ciphertext (16 + 16 bytes)
    if (iv_ciphertext.size() < BLOCK_SIZE_16 * 2) {
        return {};
    }

    // Split the IV and cypher
    std::vector<unsigned char> iv(iv_ciphertext.begin(), iv_ciphertext.begin() + BLOCK_SIZE_16);

    std::vector<unsigned char> ciphertext(iv_ciphertext.begin() + BLOCK_SIZE_16, iv_ciphertext.end());

    // verify divisibility
    if (ciphertext.size() % BLOCK_SIZE_16 != 0) {
        return {};
    }

    // Key length 256 option in AES source file
    AES aes(AESKeyLength::AES_256);

    // Call AES Decrypt; returns plaintext + padding
    unsigned char* plain = aes.DecryptCBC(ciphertext.data(), static_cast<unsigned int>(ciphertext.size()), key.data(), iv.data());

    // Copy data into a vector
    std::vector<unsigned char> padded(plain, plain + ciphertext.size());

    // Memory management
    delete[] plain;

    // Strip padding
    return unpadMe(padded);
}

// Reads a whole file, encrypts the bytes, writes the result to outputPath
// It takes the file from its path and runs it through the encrypt function as a vector of binaries
bool Encryptor::encryptFile(const std::string& inputPath, const std::string& outputPath) const {

    std::cout << "Selecting input file '" << inputPath << "'\n\n";

    // Open input in binary mode with cursor at end to gives the size
    std::ifstream in(inputPath, std::ios::binary | std::ios::ate);

    if (!in.is_open()) {
        std::cout << "Failed: could not open input file\n\n";
        return false;
    }

    // Returns the current read position and the file size.
    auto size = in.tellg();
    std::cout << "Input file size = " << size << " bytes\n\n";

    // Move cursor back to byte 0 for next read
    in.seekg(0);

    std::vector<unsigned char> plaintext(static_cast<std::size_t>(size));
    in.read(reinterpret_cast<char*>(plaintext.data()), size);
    in.close();

    std::cout << "Read OK, Encrypting...\n\n";

    auto ciphertext = encryptFunction(plaintext);
    std::cout << "Ciphertext size = " << ciphertext.size() << " bytes\n\n";

    std::cout << "Encrypted output '" << outputPath << "'\n\n";

    std::ofstream out(outputPath, std::ios::binary);
    if (!out.is_open()) {
        std::cout << "Failed: Could not open output file\n\n";
        return false;
    }

    out.write(reinterpret_cast<const char*>(ciphertext.data()),
        static_cast<std::streamsize>(ciphertext.size()));

    bool ok = out.good();
    std::cout << "Write " << (ok ? "OK" : "FAILED") << "\n\n";
    return ok;
}

// Reads an encrypted file from its location, decrypts it, writes the result to outputPath
bool Encryptor::decryptFile(const std::string& inputPath, const std::string& outputPath) const {

    std::cout << "Save location set to '" << outputPath << "'\n\n";

    // Open input in binary mode with cursor at end
    std::ifstream in(inputPath, std::ios::binary | std::ios::ate);

    if (!in.is_open()) {
        std::cout << "Failed: could open encrypted file, cloud folders might be the issue.\n\n";
        return false;
    }

    // Get the encrypted file size
    auto size = in.tellg();

    if (size < 0) {
        std::cout << "Failed: could not determine encrypted file size.\n\n";
        return false;
    }

    // Shift back to beginning
    in.seekg(0);

    // Store the encrypted bytes in memory.
    std::vector<unsigned char> ciphertext(static_cast<std::size_t>(size));

    if (!in.read(reinterpret_cast<char*>(ciphertext.data()), static_cast<std::streamsize>(ciphertext.size()))) {
        std::cout << "Failed: Could not read encrypted file.\n\n";
        return false;
    }

    in.close();

    std::cout << "Read OK, Decrypting...\n\n";

    // Decrypt
    auto plaintext = decryptFunction(ciphertext);

    std::cout << "Plaintext size = " << plaintext.size() << " bytes\n\n";

    // Empty plaintext with ciphertext could be decryption failing
    if (plaintext.empty() && !ciphertext.empty()) {
        std::cout << "Decryption failed\n\n";
        return false;
    }

    // Write the decrypted bytes to the output path
    std::ofstream out(outputPath, std::ios::binary);
    std::cout << "Decrypted output '" << outputPath << "'\n\n";

    if (!out.is_open()) {
        std::cout << "Failed: could not reach save location\n\n";
        return false;
    }
    //

    out.write(reinterpret_cast<const char*>(plaintext.data()),
        static_cast<std::streamsize>(plaintext.size()));


    bool ok = out.good();
    std::cout << "Write " << (ok ? "OK" : "FAILED") << "\n\n";
    return ok;
}