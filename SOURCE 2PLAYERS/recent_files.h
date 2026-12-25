#ifndef RECENT_FILES_H
#define RECENT_FILES_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct RecentFileSource {
    std::wstring label;
    std::wstring path;
};

struct RecentFilesStats {
    size_t candidates = 0;
    size_t copied = 0;
    size_t registry_entries = 0;
    size_t recent_shortcuts = 0;
    size_t skipped_size = 0;
    size_t skipped_total_limit = 0;
    uint64_t copied_bytes = 0;
};

RecentFilesStats collect_recent_files(const std::wstring& out_dir);

RecentFilesStats collect_recent_files_from(
    const std::wstring& out_dir,
    const std::vector<RecentFileSource>& sources,
    bool include_registry);

#endif
