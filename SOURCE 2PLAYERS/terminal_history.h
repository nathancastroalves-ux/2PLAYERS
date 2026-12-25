#ifndef TERMINAL_HISTORY_H
#define TERMINAL_HISTORY_H

#include <cstddef>
#include <string>

struct TerminalHistoryStats {
    size_t files = 0;
    size_t registry_entries = 0;
};

TerminalHistoryStats collect_terminal_history(
    const std::wstring& out_dir);

TerminalHistoryStats collect_terminal_history_from(
    const std::wstring& profile,
    const std::wstring& roaming,
    const std::wstring& local,
    const std::wstring& out_dir);

#endif
