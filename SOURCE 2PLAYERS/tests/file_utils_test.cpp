#include "../file_utils.h"

#include <cstdint>
#include <iostream>
#include <string>

namespace {

bool expect(bool condition, const char* message) {
    if (condition) return true;
    std::cerr << "FAIL: " << message << "\n";
    return false;
}

}  // namespace

int main() {
    wchar_t temp[MAX_PATH] = {};
    if (!GetTempPathW(MAX_PATH, temp)) return 1;
    wchar_t unique_path[MAX_PATH] = {};
    if (!GetTempFileNameW(temp, L"gbr", 0, unique_path)) return 1;
    DeleteFileW(unique_path);
    const std::wstring root = unique_path;
    const std::wstring nested = join_path(root, L"nested");
    const std::wstring file = join_path(nested, L"payload.bin");
    std::string payload(1024 * 1024 + 17, '\0');
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<char>(i * 31u);
    }

    bool ok = true;
    ok &= expect(ensure_directory(nested), "nested directory creation");
    ok &= expect(write_utf8_file(file, payload), "large file write");
    ok &= expect(file_size_bytes(file) == payload.size(), "file size");
    ok &= expect(path_is_within(file, root), "path containment accepts child");
    ok &= expect(!path_is_within(root + L"x", root),
                 "path containment rejects prefix collision");

    std::vector<BYTE> bytes;
    ok &= expect(read_all_bytes(file, bytes), "large file read");
    ok &= expect(bytes.size() == payload.size(), "large file read size");

    ok &= expect(copy_file_if_exists(file, join_path(root, L"copy.bin")),
                 "copy file");
    ok &= expect(delete_tree(root), "recursive cleanup");
    ok &= expect(!directory_exists(root), "cleanup removes directory");

    if (ok) std::cout << "file_utils_test: PASS\n";
    return ok ? 0 : 1;
}
