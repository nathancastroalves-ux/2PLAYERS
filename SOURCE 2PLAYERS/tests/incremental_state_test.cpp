#include "../file_utils.h"
#include "../incremental_state.h"
#include "sqlite_fixture.h"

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
    const std::wstring root = fixture::unique_temp_directory();
    if (root.empty()) return 1;
    const std::wstring first = join_path(root, L"first");
    const std::wstring second = join_path(root, L"second");
    const std::wstring state_path = join_path(root, L"state.txt");

    bool ok = true;
    ok &= expect(ensure_directory(first), "first output directory");
    ok &= expect(write_utf8_file(join_path(first, L"stable.txt"), "stable"),
                 "stable fixture");
    ok &= expect(write_utf8_file(join_path(first, L"changed.txt"), "one"),
                 "changed fixture");

    IncrementalRun run = prepare_incremental_snapshot(first, state_path);
    ok &= expect(run.stats.first_run, "first run detected");
    ok &= expect(run.stats.changed == 2, "first run includes files");
    ok &= expect(commit_incremental_state(state_path, run.state),
                 "first state commit");

    ok &= expect(ensure_directory(second), "second output directory");
    ok &= expect(write_utf8_file(join_path(second, L"stable.txt"), "stable"),
                 "stable second fixture");
    ok &= expect(write_utf8_file(join_path(second, L"changed.txt"), "two"),
                 "changed second fixture");
    run = prepare_incremental_snapshot(second, state_path);
    ok &= expect(!run.stats.first_run, "second run incremental");
    ok &= expect(run.stats.omitted_unchanged == 1,
                 "unchanged file omitted");
    ok &= expect(run.stats.changed == 1, "changed file included");
    ok &= expect(!file_exists(join_path(second, L"stable.txt")),
                 "unchanged file removed from staging");
    ok &= expect(file_exists(join_path(second, L"changed.txt")),
                 "changed file retained");
    ok &= expect(file_exists(join_path(second, L"DELTA.txt")),
                 "delta report exists");
    ok &= expect(delete_tree(root), "incremental fixture cleanup");

    if (ok) std::cout << "incremental_state_test: PASS\n";
    return ok ? 0 : 1;
}
