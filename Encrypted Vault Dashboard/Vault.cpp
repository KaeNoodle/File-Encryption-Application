#include "Vault.h"
#include "Vault.h"
#include <iomanip>
#include <sstream>
#include <fstream>
#include <filesystem>

/* Implementation of the Vault class
 * Things it should to do:
 * Access a location for files or documents.
 * Break the bytes of a file as a data stream and then run it through encryption
 * Grab and save its metadata
 * Persistence???
 *
 */

 // Vault constructor that sets creates the folder vault_data sets it as vault directory
Vault::Vault()
    : vaultDirectory(determineVaultPath()),
    indexFilePath((std::filesystem::path(determineVaultPath()) / "index.bin").string()),
    nextId(1) {
    loadIndex();
}


// Returns a path for vault data from AppData as cloud is inconsistent.
// Should resolve to C:\Users\username\AppData\Local\EncryptedVaultApp\vault_data
std::string Vault::determineVaultPath() {

    char* localAppData;
    std::size_t localAppDataSize;

    if (_dupenv_s(&localAppData, &localAppDataSize, "LOCALAPPDATA") != 0) {

        return "vault_data";
    }

    return (std::filesystem::path(localAppData) / "EncryptedVaultApp" / "vault_data").string();
}


// The live vector of metadata for currently stored files.
const std::vector<FileEntry>& Vault::listFiles() const {
    return entries;
}


// Returns the number of stored vault entries.
std::size_t Vault::size() const {
    return entries.size();
}

// Encrypts a file with a user password and stores it in vault directory.
// copies the encrypted bytes into the vault directory with ID + metadata
// It takes the path of the plaintext file and a user password
// returns true if stored successfully.
bool Vault::storeFile(const std::string& sourcePath, const std::string& filePassword) {

    //Validate
    if (!std::filesystem::exists(sourcePath) || !std::filesystem::is_regular_file(sourcePath)) {
        return false;
    }

    // Generate the metadata
    std::uint64_t fileSize = std::filesystem::file_size(sourcePath);
    std::string filename = std::filesystem::path(sourcePath).filename().string();
    std::string id = generateNextId();
    std::string destinationPath = (std::filesystem::path(vaultDirectory) / (id + ".dat")).string();

    // Builds a new encryptor from the user password and encrypts a copy of the file
    Encryptor encryptor(filePassword);
    if (!encryptor.encryptFile(sourcePath, destinationPath)) {
        return false;
    }

    // Records the metadata into the vector and Index
    entries.emplace_back(filename, id, fileSize, FileEntry::currentTimestamp());
    saveIndex();
    return true;
}


// Decrypts a stored file by ID using the user password
// and writes its plaintext to destinationPath.
// Returns false on unknown ID / wrong password / error.
bool Vault::retrieveFile(const std::string& storedId,
    const std::string& destinationPath,
    const std::string& filePassword) {

    // Search the entries vector for the ID
    for (const auto& entry : entries) {
        if (entry.getStoredId() == storedId) {

            // Builds a new encryptor from the user password and decrypts to destination
            std::string sourcePath = (std::filesystem::path(vaultDirectory) / (storedId + ".dat")).string();
            Encryptor encryptor(filePassword);
            return encryptor.decryptFile(sourcePath, destinationPath);
        }
    }

    // ID not found
    return false;
}


// Removes and deletes an entry by its given ID
bool Vault::deleteFile(const std::string& storedId) {

    // Search the entries vector for the ID
    for (auto it = entries.begin(); it != entries.end(); ++it) {
        if (it->getStoredId() == storedId) {

            // Delete the encrypted file and removes the metadata entry
            std::string entryPath = (std::filesystem::path(vaultDirectory) / (storedId + ".dat")).string();
            std::filesystem::remove(entryPath);
            entries.erase(it);


            saveIndex();
            return true;
        }
    }
    return false;
}


// Generates an ID
std::string Vault::generateNextId() {

    // Format nextId as a 4 digit string
    std::ostringstream oss;
    oss << std::setw(4) << std::setfill('0') << nextId;
    ++nextId;
    return oss.str();
}


// Reads metadata from indexFilePath.
// Returns false if the file is bad
bool Vault::loadIndex() {

    // Open the index file in binary mode
    std::ifstream in(indexFilePath, std::ios::binary);
    if (!in.is_open()) {
        return false;
    }

    // Find nextId
    std::int32_t nextIdRead = 0;
    in.read(reinterpret_cast<char*>(&nextIdRead), sizeof(nextIdRead));
    if (in.gcount() != static_cast<std::streamsize>(sizeof(nextIdRead))) {
        return false;
    }

    // Read the entry count
    std::uint32_t count = 0;
    in.read(reinterpret_cast<char*>(&count), sizeof(count));
    if (in.gcount() != static_cast<std::streamsize>(sizeof(count))) {
        return false;
    }
    if (count > 1'000'000) {
        return false;
    }

    // Reserves space
    entries.reserve(count);

    // Reads a 4 byte length followed by that many bytes into a string
    // Captures the input stream by reference.
    // Returns the string by value
    auto readString = [&in](std::string& out, bool& ok) -> void {

        // Read the 4-byte length first.
        std::uint32_t len = 0;
        in.read(reinterpret_cast<char*>(&len), sizeof(len));

        if (in.gcount() != static_cast<std::streamsize>(sizeof(len))) {
            ok = false;
            return;
        }

        // Length limiter
        if (len > 65536) {
            ok = false;
            return;
        }

        // .resize() makes the string n bytes long then read into its buffer.
        out.resize(len);
        in.read(out.data(), static_cast<std::streamsize>(len));

        // verify all bytes
        if (in.gcount() != static_cast<std::streamsize>(len)) {
            ok = false;
            return;
        }

        ok = true;
        };

    // Read each entry field
    for (std::uint32_t i = 0; i < count; ++i) {

        std::string filename;
        std::string id;
        std::uint64_t size = 0;
        std::string createdAt;

        bool ok = false;

        readString(filename, ok);
        if (!ok) return false;

        readString(id, ok);
        if (!ok) return false;

        in.read(reinterpret_cast<char*>(&size), sizeof(size));
        if (in.gcount() != static_cast<std::streamsize>(sizeof(size))) {
            return false;
        }

        readString(createdAt, ok);
        if (!ok) return false;

        entries.emplace_back(filename, id, size, createdAt);
    }

    // nextId if everything loads successfully
    nextId = nextIdRead;
    return true;
}


// Writes the metadata to indexFilePath.
// Format: nextId, entry count, length string
bool Vault::saveIndex() const {

    // Open the index file in binary mode
    std::ofstream out(indexFilePath, std::ios::binary);
    if (!out.is_open()) {
        return false;
    }

    // Write nextId as a 32 int
    std::int32_t nextIdToWrite = static_cast<std::int32_t>(nextId);
    out.write(reinterpret_cast<const char*>(&nextIdToWrite), sizeof(nextIdToWrite));

    // Write the entry count
    std::uint32_t count = static_cast<std::uint32_t>(entries.size());
    out.write(reinterpret_cast<const char*>(&count), sizeof(count));

    // Helper function that writes a string as length first then string bytes.
    auto writeString = [&out](const std::string& s) -> void {
        std::uint32_t len = static_cast<std::uint32_t>(s.size());
        out.write(reinterpret_cast<const char*>(&len), sizeof(len));
        out.write(s.data(), static_cast<std::streamsize>(s.size()));
        };

    // Merge and write each entry four fields in the order loadIndex reads
    for (const auto& entry : entries) {
        writeString(entry.getOriginalFilename());
        writeString(entry.getStoredId());
        std::uint64_t size = entry.getOriginalSize();
        out.write(reinterpret_cast<const char*>(&size), sizeof(size));
        writeString(entry.getCreatedAt());
    }

    return out.good();
}