//
// Menu Loop for the main page
//

#ifndef ENCRYPTED_VAULT_APP_DASHBOARD_H
#define ENCRYPTED_VAULT_APP_DASHBOARD_H
#include "Vault.h"
#include "Authenticator.h"


class Dashboard {


public:

    // Constructor starts the dashboard
    Dashboard();
    // Program loop
    void run();


private:

    // Handles storing and checking the password hash
    Authenticator authenticator;

    // Handles storing encrypted files and their metadata
    Vault vault;

    // Tracks successfully login
    bool authenticated;

    // Handles login.
    void authenticate();

    // Prints the menu UI
    void showMenu() const;

    // cleans menu input
    int userChoice() const;

    // Prints metadata for files stored in the vault
    void viewFile();

    // Deletes an encrypted file and its metadata
    void deleteFile();

    // Lets the user choose a plaintext file and encrypts it
    void encryptFile();

    // Lets the user decrypt a stored file
    void decryptFile();

    // Deletes all stored encrypted files
    void zeroizeAll();

    // Changes the stored login password hash
    void changePassword();
};

#endif //ENCRYPTED_VAULT_APP_DASHBOARD_H

