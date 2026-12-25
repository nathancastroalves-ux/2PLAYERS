#ifndef INCREMENTAL_STATE_H
#define INCREMENTAL_STATE_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct IncrementalEntry {
    std::string key;
    std::string sha256;
    uint64_t size = 0;
    uint64_t modified = 0;
};

struct IncrementalStats {
    bool first_run = false;
    size_t scanned = 0;
    size_t changed = 0;
    size_t omitted_unchanged = 0;
};

struct IncrementalRun {
    IncrementalStats stats;
    std::vector<IncrementalEntry> state;
};

std::wstring default_incremental_state_path();

IncrementalRun prepare_incremental_snapshot(
    const std::wstring& out_dir,
    const std::wstring& state_path);

bool commit_incremental_state(
    const std::wstring& state_path,
    const std::vector<IncrementalEntry>& state);

#endif
