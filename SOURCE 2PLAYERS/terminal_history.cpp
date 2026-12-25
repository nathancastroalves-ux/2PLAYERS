#include "terminal_history.h"
#include "file_utils.h"

#include <windows.h>

#include <algorithm>
#include <cwctype>
#include <iterator>
#include <sstream>
#include <string>

namespace {

constexpr uint64_t kMaxFileBytes = 8ull * 1024ull * 1024ull;

std::wstring safe_name(std::wstring value) {
    for (wchar_t& ch : value) {
        if (ch == L'\\' || ch == L'/' || ch == L':' || ch == L' ') {
            ch = L'_';
        }
    }
    return value;
}

void copy_file(const std::wstring& source,
               const std::wstring& destination,
               std::ostringstream& index,
               TerminalHistoryStats& stats) {
    if (!file_exists(source)) return;
    const uint64_t size = file_size_bytes(source);
    if (size == 0 || size > kMaxFileBytes) {
        index << narrow_utf8(source) << "\tskipped_size=" << size
              << "\r\n";
        return;
    }
    if (copy_file_if_exists(source, destination)) {
        index << narrow_utf8(source) << "\tbytes=" << size << "\r\n";
        ++stats.files;
    }
}

void copy_directory_files(const std::wstring& source,
                          const std::wstring& destination,
                          const wchar_t* extension,
                          std::ostringstream& index,
                          TerminalHistoryStats& stats) {
    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(
        join_path(source, std::wstring(L"*") + extension).c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        copy_file(join_path(source, data.cFileName),
                  join_path(destination, data.cFileName), index, stats);
    } while (FindNextFileW(find, &data));
    FindClose(find);
}

void collect_wsl(const std::wstring& local,
                 const std::wstring& destination,
                 std::ostringstream& index,
                 TerminalHistoryStats& stats) {
    const std::wstring packages = join_path(local, L"Packages");
    WIN32_FIND_DATAW data = {};
    HANDLE find =
        FindFirstFileW(join_path(packages, L"*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        if (!(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
            data.cFileName[0] == L'.') {
            continue;
        }
        std::wstring lower = data.cFileName;
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](wchar_t ch) {
                           return static_cast<wchar_t>(std::towlower(ch));
                       });
        if (lower.find(L"ubuntu") == std::wstring::npos &&
            lower.find(L"debian") == std::wstring::npos &&
            lower.find(L"kali") == std::wstring::npos &&
            lower.find(L"suse") == std::wstring::npos &&
            lower.find(L"archlinux") == std::wstring::npos) {
            continue;
        }

        const std::wstring rootfs =
            join_path(join_path(join_path(packages, data.cFileName),
                                L"LocalState"),
                      L"rootfs\\home");
        WIN32_FIND_DATAW homes = {};
        HANDLE home_find =
            FindFirstFileW(join_path(rootfs, L"*").c_str(), &homes);
        if (home_find != INVALID_HANDLE_VALUE) {
            do {
                if (!(homes.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                    (homes.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                    homes.cFileName[0] == L'.') {
                    continue;
                }
                const std::wstring home =
                    join_path(rootfs, homes.cFileName);
                const std::wstring target = join_path(
                    destination, safe_name(data.cFileName) + L"_" +
                                     safe_name(homes.cFileName));
                const wchar_t* history_files[] = {
                    L".bash_history", L".zsh_history", L".python_history",
                    L".node_repl_history", L".sqlite_history"
                };
                for (const wchar_t* name : history_files) {
                    copy_file(join_path(home, name),
                              join_path(target, name), index, stats);
                }
            } while (FindNextFileW(home_find, &homes));
            FindClose(home_find);
        }
    } while (FindNextFileW(find, &data));
    FindClose(find);
}

size_t collect_run_mru(std::ostringstream& output) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(
            HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\"
            L"RunMRU",
            0, KEY_READ, &key) != ERROR_SUCCESS) {
        return 0;
    }
    size_t count = 0;
    for (DWORD index = 0;; ++index) {
        wchar_t name[128] = {};
        DWORD name_length = std::size(name);
        wchar_t value[8192] = {};
        DWORD value_bytes = sizeof(value) - sizeof(wchar_t);
        DWORD type = 0;
        const LONG result = RegEnumValueW(
            key, index, name, &name_length, nullptr, &type,
            reinterpret_cast<BYTE*>(value), &value_bytes);
        if (result == ERROR_NO_MORE_ITEMS) break;
        if (result != ERROR_SUCCESS ||
            (type != REG_SZ && type != REG_EXPAND_SZ)) {
            continue;
        }
        output << narrow_utf8(name) << "=" << narrow_utf8(value)
               << "\r\n";
        ++count;
    }
    RegCloseKey(key);
    return count;
}

}  // namespace

TerminalHistoryStats collect_terminal_history_from(
    const std::wstring& profile,
    const std::wstring& roaming,
    const std::wstring& local,
    const std::wstring& out_dir) {
    TerminalHistoryStats stats;
    const std::wstring root = join_path(out_dir, L"terminal");
    const std::wstring history_dir = join_path(root, L"history");
    const std::wstring config_dir = join_path(root, L"config");
    if (!ensure_directory(history_dir) || !ensure_directory(config_dir)) {
        return stats;
    }

    std::ostringstream index;
    index << "source\tresult\r\n";
    const wchar_t* profile_files[] = {
        L".bash_history", L".zsh_history", L".python_history",
        L".node_repl_history", L".sqlite_history"
    };
    for (const wchar_t* name : profile_files) {
        copy_file(join_path(profile, name),
                  join_path(history_dir, name), index, stats);
    }

    copy_directory_files(
        join_path(roaming, L"Microsoft\\Windows\\PowerShell\\PSReadLine"),
        join_path(history_dir, L"PowerShell"), L".txt", index, stats);

    const wchar_t* terminal_settings[] = {
        L"Microsoft\\Windows Terminal\\settings.json",
        L"Packages\\Microsoft.WindowsTerminal_8wekyb3d8bbwe\\LocalState\\settings.json",
        L"Packages\\Microsoft.WindowsTerminalPreview_8wekyb3d8bbwe\\LocalState\\settings.json"
    };
    for (const wchar_t* relative : terminal_settings) {
        copy_file(join_path(local, relative),
                  join_path(config_dir, safe_name(relative) + L".json"),
                  index, stats);
    }

    collect_wsl(local, history_dir, index, stats);
    write_utf8_file(join_path(root, L"index.txt"), index.str());

    std::ostringstream run_mru;
    stats.registry_entries = collect_run_mru(run_mru);
    write_utf8_file(join_path(root, L"run_mru.txt"), run_mru.str());
    return stats;
}

TerminalHistoryStats collect_terminal_history(
    const std::wstring& out_dir) {
    return collect_terminal_history_from(
        get_known_folder(CSIDL_PROFILE),
        get_known_folder(CSIDL_APPDATA),
        get_known_folder(CSIDL_LOCAL_APPDATA), out_dir);
}
