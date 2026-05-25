#include "FileEntry.h"
#include <ctime>
#include <sstream>

//
// FileEntry class
// Holds the metadata for a single file stored in the vault
//

// FileEntry constructor that sets all four metadata fields from the arguments
FileEntry::FileEntry(
    const std::string& originalFilename,
    const std::string& storedId,
    std::uint64_t originalSize,
    const std::string& createTime)

    : originalFilename(originalFilename),
    storedId(storedId),
    originalSize(originalSize),
    createTime(createTime) {

}
// Returns the original filename
const std::string& FileEntry::getOriginalFilename() const {
    return originalFilename;
}
// Returns the file ID
const std::string& FileEntry::getStoredId() const {
    return storedId;
}
// Returns the plaintext size
std::uint64_t FileEntry::getOriginalSize() const {
    return originalSize;
}
// Returns the timestamp when the entry was created
const std::string& FileEntry::getCreatedAt() const {
    return createTime;
}

// Returns a summary of the metadata
std::string FileEntry::displayMetadata() const {
    std::ostringstream oss;
    oss << originalSize << " bytes  " << createTime << "  " << originalFilename;
    return oss.str();
}
// Returns the local time as a string
std::string FileEntry::currentTimestamp()
{
    // Current time in seconds
    std::time_t now = std::time(nullptr);

    std::tm localTime{};
    localtime_s(&localTime, &now);

    // Format into a string
    char buffer[32]{};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", &localTime);

    return std::string(buffer);
}
