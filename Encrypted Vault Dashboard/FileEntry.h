//
// Created by kiwas on 3-May-26.
//

#ifndef ENCRYPTED_VAULT_APP_FILEENTRY_H
#define ENCRYPTED_VAULT_APP_FILEENTRY_H

#include <string>
#include <cstdint>

//
// Holds the metadata for a single file stored in the vault
//

class FileEntry {

public:

    // Constructor sets metadata fields
    FileEntry(
        const std::string& originalFilename,
        const std::string& storedId,
        std::uint64_t originalSize,
        const std::string& createTime);

    // Returns the original filename
    const std::string& getOriginalFilename() const;

    // Returns the file ID
    const std::string& getStoredId() const;

    // Returns the plaintext size
    std::uint64_t getOriginalSize() const;

    // Returns the timestamp when the entry was created
    const std::string& getCreatedAt() const;

    // Returns a summary of the metadata
    std::string displayMetadata() const;

    // Returns the local time as a string
    static std::string currentTimestamp();


private:

    // metadata
    std::string originalFilename;
    std::string storedId;
    std::uint64_t originalSize;
    std::string createTime;

};

#endif //ENCRYPTED_VAULT_APP_FILEENTRY_H