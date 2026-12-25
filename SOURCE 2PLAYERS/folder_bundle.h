#ifndef FOLDER_BUNDLE_H
#define FOLDER_BUNDLE_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct FolderBundleArchive {
    std::wstring path;
    std::wstring upload_name;
    std::vector<std::wstring> groups;
    size_t files = 0;
    uint64_t bytes = 0;
    std::string sha256;
};

bool create_folder_bundle(
    const std::wstring& source_dir,
    const std::wstring& bundle_root,
    uint64_t target_bytes,
    uint64_t maximum_bytes,
    std::vector<FolderBundleArchive>& archives);

#endif
