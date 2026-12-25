#include "../file_utils.h"
#include "../recent_files.h"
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

bool create_sparse_file(const std::wstring& path, uint64_t size) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER value = {};
    value.QuadPart = static_cast<LONGLONG>(size);
    const bool success =
        SetFilePointerEx(file, value, nullptr, FILE_BEGIN) &&
        SetEndOfFile(file);
    CloseHandle(file);
    return success;
}

}  // namespace

int main() {
    const std::wstring root = fixture::unique_temp_directory();
    if (root.empty()) return 1;
    const std::wstring source = join_path(root, L"source");
    const std::wstring nested = join_path(source, L"nested");
    const std::wstring output = join_path(root, L"output");

    bool ok = true;
    ok &= expect(ensure_directory(nested), "recent source directory");
    ok &= expect(write_utf8_file(join_path(source, L"notes.txt"),
                                 "fixture"),
                 "text fixture");
    ok &= expect(
        write_utf8_file(join_path(nested, L"recent.json"), "{}"),
        "nested fixture");
    ok &= expect(write_utf8_file(join_path(source, L"ignored.exe"),
                                 "fixture"),
                 "disallowed fixture");
    ok &= expect(create_sparse_file(join_path(source, L"oversized.pdf"),
                                    9ull * 1024ull * 1024ull),
                 "oversized fixture");

    const std::vector<RecentFileSource> sources = {
        {L"Documents", source}
    };
    const RecentFilesStats stats =
        collect_recent_files_from(output, sources, false);
    ok &= expect(stats.candidates >= 3, "recent candidates found");
    ok &= expect(stats.copied == 2, "allowed recent files copied");
    ok &= expect(stats.skipped_size == 1, "oversized file skipped");
    ok &= expect(
        file_exists(join_path(output, L"files\\Documents\\notes.txt")),
        "text copied");
    ok &= expect(
        file_exists(
            join_path(output, L"files\\Documents\\nested\\recent.json")),
        "nested file copied");
    ok &= expect(
        !file_exists(join_path(output, L"files\\Documents\\ignored.exe")),
        "disallowed extension skipped");
    ok &= expect(file_exists(join_path(output, L"files\\recent_index.txt")),
                 "recent index exists");
    ok &= expect(delete_tree(root), "recent fixture cleanup");

    if (ok) std::cout << "recent_files_test: PASS\n";
    return ok ? 0 : 1;
}
