#ifndef ENCRYPTED_VAULT_APP_VAULT_H
#define ENCRYPTED_VAULT_APP_VAULT_H

#include "FileEntry.h"
#include "EncryptModule.h"
#include <string>
#include <vector>

//
// Central class that owns and manages all stored files
//


class Vault {


public:

    // Constructor that sets creates the folder vault_data sets it as vault directory
    Vault();

    // Returns the list of entries
    const std::vector<FileEntry>& listFiles() const;

    // Returns the number of stored vault entries.
    std::size_t size() const;


    // Encrypts a file with a user password and stores it in vault directory.
    // copies the encrypted bytes into the vault directory with ID + metadata
    // It takes the path of the plaintext file and a user password
    // returns true if stored successfully.
    bool storeFile(const std::string& sourcePath, const std::string& filePassword);

    // Decrypts a stored file by ID using the user password
    // and writes its plaintext to destinationPath.
    // Returns false on unknown ID / wrong password / error.
    bool retrieveFile(const std::string& storedId,
        const std::string& destinationPath,
        const std::string& filePassword);


    // Removes and deletes an entry by its given ID
    bool deleteFile(const std::string& storedId);


private:

    // The directory on disk where encrypted files are stored
    std::string vaultDirectory;

    // Path to the index (metadata) file
    std::string indexFilePath;

    // Creates a vault directory under the local app data folder
    // OneDrive CANNOT SYNC SAVED FILES
    static std::string determineVaultPath();

    // Writes the metadata to indexFilePath
    bool saveIndex() const;

    // Reads metadata from indexFilePath
    bool loadIndex();

    // The live vector of metadata for currently stored files.
    std::vector<FileEntry> entries;

    // Counter for iterating ID numbers.
    int nextId;

    // Generates an ID
    std::string generateNextId();


};

#endif //ENCRYPTED_VAULT_APP_VAULT_H
