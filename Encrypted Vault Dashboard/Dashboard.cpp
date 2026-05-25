#include "Dashboard.h"
#include <iostream>
#include <string>
#include <limits>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <commdlg.h>

/*
 * Main Dashboard Loop
 * This will be called by main, Then prompt the user for the password to enter the application.
 *
 * Once in, The user should be presented with the options to interact with the options.
 */

 // Dashboard constructor
Dashboard::Dashboard() : authenticated(false), vault() {

}

// Runs the login loop, then loops the menu
void Dashboard::run() {

    std::cout << "Welcome to the Vault...\n" << std::endl;

    while (!authenticated) {
        authenticate();
    }

    while (authenticated) {

        //Main loop of the Dashboard
        showMenu();

        int choiceNumber = userChoice();
        switch (choiceNumber) {

        case 1: viewFile(); break;
        case 2: encryptFile(); break;
        case 3: decryptFile(); break;
        case 4: deleteFile(); break;
        case 5: changePassword(); break;
        case 1001: zeroizeAll(); break;
        case 0: std::cout << "Exiting...\n";
            authenticated = false;
            break;

        default:
            std::cout << "Invalid Option\n"; break;

        }
    }
}

// Handles login authority
void Dashboard::authenticate() {

    // Initialization for first time run
    if (!authenticator.confirmInitialized()) {

        //Set first login password
        std::cout << "\nNo login password set. Please choose one to begin.";
        std::cout << "Create login password: " << std::flush;
        std::string password;
        std::getline(std::cin, password);

        if (password.empty()) {
            std::cout << "Password cannot be empty.\n";
            return;
        }

        std::cout << "Confirm password: \n" << std::flush;
        std::string confirm;
        std::getline(std::cin, confirm);

        if (password != confirm) {
            std::cout << "Passwords do not match.\n";
            return;
        }


        // Save the hash to disk
        if (!authenticator.initialize(password)) {
            std::cout << "Failed to save login password.\n";
            return;
        }

        authenticated = true;
        std::cout << "Login password set.\n";
        return;
    }

    //Normal Login
    std::cout << "Enter Login password: " << std::flush;
    std::string password;
    std::getline(std::cin, password);

    if (password.empty()) {
        std::cout << "Password cannot be empty.\n";
        return;
    }

    if (!authenticator.verifyHash(password)) {
        std::cout << "Incorrect password.\n";
        return;
    }

    authenticated = true;
    std::cout << "Authenticated. Vault is opening...\n";
}

// Cleans user menu input
int Dashboard::userChoice() const {

    int choiceNumber = 0;

    std::cin >> choiceNumber;

    if (std::cin.fail()) {
        std::cin.clear();
        choiceNumber = -1;

    }
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

    return choiceNumber;

}

//Menu UI
void Dashboard::showMenu() const {

    std::cout << "\n---- Vault Options ----\n";
    std::cout << "1. View stored files." << std::endl;
    std::cout << "2. Encrypt file into database." << std::endl;
    std::cout << "3. Decrypt file from database." << std::endl;
    std::cout << "4. Delete a stored file." << std::endl;
    std::cout << "5. Change vault password" << std::endl;
    std::cout << "1001. EMERGENCY ZEROIZE ALL" << std::endl;
    std::cout << "0. Exit\n" << std::endl;
    std::cout << "Enter choice: ";

}

// Windows dialog file pathfinder and returns the input file path
std::string OpenDialog() {
    char filename[MAX_PATH] = "";
    OPENFILENAMEA ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFile = filename;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;
    if (GetOpenFileNameA(&ofn) != 0) {
        return filename;
    }
    return "";
}
// Windows Dialog file pathsaver and returns the file path
std::string SaveDialog() {
    char filename[MAX_PATH] = "";
    OPENFILENAMEA ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFile = filename;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (GetSaveFileNameA(&ofn) != 0) {
        return filename;
    }
    return "";
}


// Prints the stored metadata of files in the vault
void Dashboard::viewFile() {

    const auto& entries = vault.listFiles();

    if (entries.empty()) {
        std::cout << "Vault has no files.\n";
        return;
    }

    std::cout << "\nStored Files: " << entries.size() << "\n" << std::endl;
    std::cout << "---------------------------------------------";

    //Loops each entry
    for (const auto& entry : entries) {

        std::cout << "\nID: " << entry.getStoredId() << " | " << entry.displayMetadata();

    }
}

// Lets the user choose a file, set a file password, and encrypt it into the vault
void Dashboard::encryptFile() {

    // Open the Windows dialog
    std::string sourcePath = OpenDialog();

    // If dialog cancels
    if (sourcePath.empty()) {
        std::cout << "No file selected.\n";
        return;
    }

    // Password used to encrypt file
    std::cout << "Set password for selected file: " << std::flush;
    std::string filePassword;
    std::getline(std::cin, filePassword);

    if (filePassword.empty()) {
        std::cout << "File password cannot be empty.\n";
        return;
    }


    // Confirm password
    std::cout << "Confirm file password: " << std::flush;
    std::string confirmPassword;
    std::getline(std::cin, confirmPassword);

    if (filePassword != confirmPassword) {
        std::cout << "File passwords do not match.\n";
        return;
    }

    // Vault encrypts the file using password
    if (vault.storeFile(sourcePath, filePassword)) {
        std::cout << "File encrypted and stored. Remember this file password\n";

    }
    else {
        std::cout << "Failed to store file (check the path and password).\n";
    }
}

// Lets the user decrypt a stored file to a selected save location
void Dashboard::decryptFile() {

    // Ask for file ID
    std::cout << "Stored ID to decrypt: " << std::flush;
    std::string id;
    std::getline(std::cin, id);

    //Opens the dialog
    std::cout << "Choose where to save the decrypted file...\n";
    std::string destination = SaveDialog();

    // If dialog cancels
    if (destination.empty()) {
        std::cout << "No destination selected.\n";
        return;
    }

    // Get password that was used to encrypt
    std::cout << "Password for this file: " << std::flush;
    std::string filePassword;
    std::getline(std::cin, filePassword);

    if (filePassword.empty()) {
        std::cout << "File password cannot be empty.\n";
        return;
    }

    // Vault decrypts file and saves it at location
    if (vault.retrieveFile(id, destination, filePassword)) {
        std::cout << "File decrypted to " << destination << "\n";
    }

    else {
        std::cout << "Retrieval failed: Unknown ID / Wrong password / Error).\n";
    }
}

// Deletes a file stored in the database
void Dashboard::deleteFile() {

    std::cout << "Stored ID to delete: " << std::flush;
    std::string id;
    std::getline(std::cin, id);

    if (vault.deleteFile(id)) {
        std::cout << "Entry deleted.\n";
    }
    else {
        std::cout << "No entry with that ID.\n";
    }
}

// Lets the user change the login password stored using authenticator
void Dashboard::changePassword() {

    // Ask password and verify it
    std::cout << "Current password: " << std::flush;
    std::string oldPassword;
    std::getline(std::cin, oldPassword);

    if (!authenticator.verifyHash(oldPassword)) {
        std::cout << "Incorrect current password.\n";
        return;
    }

    // Ask new password and confirm
    std::cout << "New password: " << std::flush;
    std::string newPassword;
    std::getline(std::cin, newPassword);

    if (newPassword.empty()) {
        std::cout << "New password cannot be empty.\n";
        return;
    }

    std::cout << "Confirm new password: " << std::flush;
    std::string confirm;
    std::getline(std::cin, confirm);

    if (newPassword != confirm) {
        std::cout << "New passwords do not match.\n";
        return;
    }

    // Save the new password hash to disk.
    if (!authenticator.changePassword(oldPassword, newPassword)) {
        std::cout << "Failed to update the saved login password.\n";
        return;
    }

    std::cout << "Login password changed.\n";
}

// Deletes every stored encrypted file
void Dashboard::zeroizeAll() {

    // Check whether there is anything to delete.
    const auto& entries = vault.listFiles();

    if (entries.empty()) {
        std::cout << "Vault has no files to zeroize.\n";
        return;
    }

    // Ask for the login password and verify
    std::cout << "Current login password: " << std::flush;
    std::string password;
    std::getline(std::cin, password);

    if (!authenticator.verifyHash(password)) {
        std::cout << "Incorrect login password. Zeroize cancelled.\n";
        return;
    }

    // Doublecheck the user wants to
    std::cout << "Type    zerozero    to permanently delete all stored encrypted files: " << std::flush;
    std::string confirmation;
    std::getline(std::cin, confirmation);

    if (confirmation != "zerozero") {
        std::cout << "Wrong input. Cancelled.\n";
        return;
    }

    // Copy the IDs to delete
    std::vector<std::string> to_delete;
    for (const auto& entry : entries) {
        to_delete.push_back(entry.getStoredId());
    }

    // Delete
    std::size_t delete_count = 0;
    for (const auto& id : to_delete) {
        if (vault.deleteFile(id)) {
            ++delete_count;
        }
    }

    std::cout << "Zeroize complete. Deleted " << delete_count << " stored file(s).\n";
}


