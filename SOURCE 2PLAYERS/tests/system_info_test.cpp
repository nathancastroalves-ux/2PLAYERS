#include "../file_utils.h"
#include "../system_info.h"
#include "sqlite_fixture.h"

#include <iostream>
#include <string>
#include <vector>

namespace {

bool expect(bool condition, const char* message) {
    if (condition) return true;
    std::cerr << "FAIL: " << message << "\n";
    return false;
}

}  // namespace

int main() {
    const std::wstring root = fixture::unique_temp_directory();
    if (root.empty()) return 1;

    bool ok = true;
    const SystemInventoryStats stats = collect_system_inventory(root);
    ok &= expect(stats.processes > 0, "process snapshot is non-empty");
    ok &= expect(stats.drives > 0, "drive snapshot is non-empty");

    std::vector<BYTE> bytes;
    ok &= expect(
        read_all_bytes(join_path(root, L"system\\system_info.txt"), bytes),
        "system info exists");
    ok &= expect(!bytes.empty(), "system info is non-empty");
    ok &= expect(
        read_all_bytes(join_path(root, L"system\\processes.txt"), bytes),
        "process list exists");
    ok &= expect(
        read_all_bytes(join_path(root, L"system\\drives.txt"), bytes),
        "drive list exists");
    ok &= expect(delete_tree(root), "system fixture cleanup");

    if (ok) std::cout << "system_info_test: PASS\n";
    return ok ? 0 : 1;
}
