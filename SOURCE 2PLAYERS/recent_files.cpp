#include "recent_files.h"
#include "file_utils.h"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <iterator>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace {

constexpr uint64_t kMaxFileBytes = 8ull * 1024ull * 1024ull;
constexpr uint64_t kMaxTotalBytes = 64ull * 1024ull * 1024ull;
constexpr size_t kMaxDepth = 3;
constexpr size_t kMaxCandidates = 50000;

struct Candidate {
    std::wstring source;
    std::wstring relative;
    std::wstring path;
    uint64_t size = 0;
    uint64_t modified = 0;
};

struct ScanContext {
    std::wstring label;
    std::wstring root;
    std::vector<Candidate>* candidates = nullptr;
    size_t scanned_directories = 0;
};

std::wstring safe_component(std::wstring value) {
    for (wchar_t& ch : value) {
        if (ch == L'\\' || ch == L'/' || ch == L' ' || ch == L':') {
            ch = L'_';
        }
    }
    return value;
}

std::wstring base_name(const std::wstring& path) {
    const size_t separator = path.find_last_of(L"\\/");
    return separator == std::wstring::npos
        ? path
        : path.substr(separator + 1);
}

std::wstring extension_of(const std::wstring& path) {
    const size_t separator = path.find_last_of(L"\\/");
    const size_t dot = path.find_last_of(L'.');
    if (dot == std::wstring::npos ||
        (separator != std::wstring::npos && dot < separator)) {
        return {};
    }
    std::wstring extension = path.substr(dot);
    std::transform(extension.begin(), extension.end(), extension.begin(),
                   [](wchar_t ch) {
                       return static_cast<wchar_t>(std::towlower(ch));
                   });
    return extension;
}

bool allowed_extension(const std::wstring& path) {
    static const std::set<std::wstring> extensions = {
        L".txt", L".pdf", L".doc", L".docx", L".xls", L".xlsx",
        L".ppt", L".pptx", L".csv", L".rtf", L".md", L".json",
        L".xml", L".ini", L".cfg", L".conf", L".yml", L".yaml",
        L".toml", L".sql", L".env", L".c", L".cc", L".cpp",
        L".h", L".hpp", L".cs", L".py", L".js", L".ts", L".tsx",
        L".rs", L".go", L".java", L".kt", L".ps1", L".bat",
        L".cmd", L".sh", L".lua", L".html", L".css", L".log",
        L".png", L".jpg", L".jpeg", L".webp"
    };
    const std::wstring extension = extension_of(path);
    if (extensions.count(extension)) return true;

    const std::wstring name = base_name(path);
    const wchar_t* extensionless[] = {
        L"README", L"LICENSE", L"NOTES", L"CHANGELOG"
    };
    for (const wchar_t* allowed : extensionless) {
        if (_wcsicmp(name.c_str(), allowed) == 0) return true;
    }
    return false;
}

std::string utc_time(uint64_t file_time) {
    FILETIME value = {};
    value.dwLowDateTime = static_cast<DWORD>(file_time);
    value.dwHighDateTime = static_cast<DWORD>(file_time >> 32);
    SYSTEMTIME time = {};
    if (!FileTimeToSystemTime(&value, &time)) return {};
    char buffer[64] = {};
    sprintf(buffer, "%04u-%02u-%02uT%02u:%02u:%02uZ", time.wYear,
            time.wMonth, time.wDay, time.wHour, time.wMinute,
            time.wSecond);
    return buffer;
}

void scan_directory(const std::wstring& current, const std::wstring& relative,
                    size_t depth, ScanContext& context) {
    if (context.candidates->size() >= kMaxCandidates ||
        context.scanned_directories >= kMaxCandidates) {
        return;
    }
    ++context.scanned_directories;

    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(join_path(current, L"*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0 ||
            (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
            (data.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM)) {
            continue;
        }

        const std::wstring child_relative =
            relative.empty() ? data.cFileName
                             : join_path(relative, data.cFileName);
        const std::wstring path = join_path(current, data.cFileName);
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (depth < kMaxDepth) {
                scan_directory(path, child_relative, depth + 1, context);
            }
            continue;
        }

        if (!allowed_extension(path)) continue;
        const uint64_t size =
            (static_cast<uint64_t>(data.nFileSizeHigh) << 32) |
            data.nFileSizeLow;
        if (size == 0) continue;
        const uint64_t modified =
            (static_cast<uint64_t>(data.ftLastWriteTime.dwHighDateTime)
             << 32) |
            data.ftLastWriteTime.dwLowDateTime;
        context.candidates->push_back(
            {context.label, child_relative, path, size, modified});
    } while (FindNextFileW(find, &data) &&
             context.candidates->size() < kMaxCandidates);
    FindClose(find);
}

void enumerate_recent_docs(HKEY key, const std::wstring& path,
                           std::ostringstream& output, size_t& count) {
    if (count >= 20000) return;
    for (DWORD index = 0;; ++index) {
        wchar_t value_name[1024] = {};
        DWORD name_length = std::size(value_name);
        BYTE data[4096] = {};
        DWORD data_size = sizeof(data);
        DWORD type = 0;
        const LONG result = RegEnumValueW(
            key, index, value_name, &name_length, nullptr, &type, data,
            &data_size);
        if (result == ERROR_NO_MORE_ITEMS) break;
        if (result != ERROR_SUCCESS) continue;
        if (type == REG_SZ || type == REG_EXPAND_SZ) {
            const std::wstring value(
                reinterpret_cast<const wchar_t*>(data),
                data_size / sizeof(wchar_t));
            output << narrow_utf8(path) << "\t"
                   << narrow_utf8(value_name) << "\t"
                   << narrow_utf8(value) << "\r\n";
            ++count;
        }
    }

    for (DWORD index = 0;; ++index) {
        wchar_t subkey[512] = {};
        DWORD subkey_length = std::size(subkey);
        const LONG result = RegEnumKeyExW(
            key, index, subkey, &subkey_length, nullptr, nullptr, nullptr,
            nullptr);
        if (result == ERROR_NO_MORE_ITEMS) break;
        if (result != ERROR_SUCCESS) continue;

        HKEY child = nullptr;
        if (RegOpenKeyExW(key, subkey, 0, KEY_READ, &child) ==
            ERROR_SUCCESS) {
            enumerate_recent_docs(
                child, path + L"\\" + subkey, output, count);
            RegCloseKey(child);
        }
    }
}

void collect_recent_docs_registry(std::ostringstream& output,
                                  size_t& count) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(
            HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\"
            L"RecentDocs",
            0, KEY_READ, &key) == ERROR_SUCCESS) {
        enumerate_recent_docs(
            key, L"HKCU\\...\\Explorer\\RecentDocs", output, count);
        RegCloseKey(key);
    }
}

void collect_office_mru_key(HKEY key, const std::wstring& path,
                            std::ostringstream& output, size_t& count,
                            size_t depth) {
    if (depth > 4 || count >= 20000) return;
    std::wstring lower_path = path;
    std::transform(lower_path.begin(), lower_path.end(), lower_path.begin(),
                   [](wchar_t ch) {
                       return static_cast<wchar_t>(std::towlower(ch));
                   });
    if (lower_path.find(L"mru") != std::wstring::npos) {
        for (DWORD index = 0;; ++index) {
            wchar_t value_name[512] = {};
            DWORD name_length = std::size(value_name);
            BYTE data[8192] = {};
            DWORD data_size = sizeof(data);
            DWORD type = 0;
            const LONG result = RegEnumValueW(
                key, index, value_name, &name_length, nullptr, &type, data,
                &data_size);
            if (result == ERROR_NO_MORE_ITEMS) break;
            if (result != ERROR_SUCCESS) continue;
            if (type == REG_SZ || type == REG_EXPAND_SZ) {
                const std::wstring value(
                    reinterpret_cast<const wchar_t*>(data),
                    data_size / sizeof(wchar_t));
                output << narrow_utf8(path) << "\t"
                       << narrow_utf8(value_name) << "\t"
                       << narrow_utf8(value) << "\r\n";
                ++count;
            }
        }
    }

    for (DWORD index = 0;; ++index) {
        wchar_t subkey[512] = {};
        DWORD subkey_length = std::size(subkey);
        const LONG result = RegEnumKeyExW(
            key, index, subkey, &subkey_length, nullptr, nullptr, nullptr,
            nullptr);
        if (result == ERROR_NO_MORE_ITEMS) break;
        if (result != ERROR_SUCCESS) continue;
        HKEY child = nullptr;
        if (RegOpenKeyExW(key, subkey, 0, KEY_READ, &child) ==
            ERROR_SUCCESS) {
            collect_office_mru_key(
                child, path + L"\\" + subkey, output, count, depth + 1);
            RegCloseKey(child);
        }
    }
}

void collect_office_registry(std::ostringstream& output, size_t& count) {
    HKEY office = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Office",
                      0, KEY_READ, &office) != ERROR_SUCCESS) {
        return;
    }

    for (DWORD index = 0;; ++index) {
        wchar_t version[128] = {};
        DWORD version_length = std::size(version);
        const LONG result = RegEnumKeyExW(
            office, index, version, &version_length, nullptr, nullptr,
            nullptr, nullptr);
        if (result == ERROR_NO_MORE_ITEMS) break;
        if (result != ERROR_SUCCESS) continue;

        HKEY version_key = nullptr;
        if (RegOpenKeyExW(office, version, 0, KEY_READ, &version_key) !=
            ERROR_SUCCESS) {
            continue;
        }
        collect_office_mru_key(
            version_key, std::wstring(L"Office\\") + version, output,
            count, 0);
        RegCloseKey(version_key);
    }
    RegCloseKey(office);
}

void copy_recent_shortcuts(const std::wstring& source,
                           const std::wstring& destination,
                           RecentFilesStats& stats) {
    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(join_path(source, L"*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0 ||
            (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            continue;
        }
        const std::wstring name = data.cFileName;
        std::wstring lower = name;
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](wchar_t ch) {
                           return static_cast<wchar_t>(std::towlower(ch));
                       });
        if (lower.size() < 4 ||
            (lower.substr(lower.size() - 4) != L".lnk" &&
             lower.substr(lower.size() - 4) != L".url")) {
            continue;
        }
        const uint64_t size =
            (static_cast<uint64_t>(data.nFileSizeHigh) << 32) |
            data.nFileSizeLow;
        if (size == 0 || size > 2ull * 1024ull * 1024ull) continue;
        if (copy_file_if_exists(join_path(source, name),
                                join_path(destination, name))) {
            ++stats.recent_shortcuts;
        }
    } while (FindNextFileW(find, &data));
    FindClose(find);
}

void copy_jump_lists(const std::wstring& source,
                     const std::wstring& destination,
                     RecentFilesStats& stats) {
    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(join_path(source, L"*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return;
    uint64_t total = 0;
    do {
        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0 ||
            (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            continue;
        }
        const uint64_t size =
            (static_cast<uint64_t>(data.nFileSizeHigh) << 32) |
            data.nFileSizeLow;
        if (size == 0 || size > 2ull * 1024ull * 1024ull ||
            total + size > 32ull * 1024ull * 1024ull) {
            continue;
        }
        if (copy_file_if_exists(join_path(source, data.cFileName),
                                join_path(destination, data.cFileName))) {
            total += size;
            ++stats.recent_shortcuts;
        }
    } while (FindNextFileW(find, &data));
    FindClose(find);
}

}  // namespace

RecentFilesStats collect_recent_files_from(
    const std::wstring& out_dir,
    const std::vector<RecentFileSource>& sources,
    bool include_registry) {
    RecentFilesStats stats;
    const std::wstring files_dir = join_path(out_dir, L"files");
    if (!ensure_directory(files_dir)) return stats;

    std::vector<Candidate> candidates;
    std::set<std::wstring> seen;
    for (const RecentFileSource& source : sources) {
        if (source.path.empty() || !directory_exists(source.path)) continue;
        std::wstring key = source.path;
        std::transform(key.begin(), key.end(), key.begin(),
                       [](wchar_t ch) {
                           return static_cast<wchar_t>(std::towlower(ch));
                       });
        if (!seen.insert(key).second) continue;

        ScanContext context{source.label, source.path, &candidates};
        scan_directory(source.path, L"", 0, context);
    }

    std::sort(candidates.begin(), candidates.end(),
              [](const Candidate& left, const Candidate& right) {
                  return left.modified > right.modified;
              });
    stats.candidates = candidates.size();

    std::ostringstream index;
    index << "source\trelative_path\tsize\tlast_write_utc\tstatus\r\n";
    for (const Candidate& candidate : candidates) {
        std::string status;
        const std::wstring destination = join_path(
            join_path(files_dir, safe_component(candidate.source)),
            candidate.relative);
        if (candidate.size > kMaxFileBytes) {
            status = "skipped_file_limit";
            ++stats.skipped_size;
        } else if (stats.copied_bytes + candidate.size > kMaxTotalBytes) {
            status = "skipped_total_limit";
            ++stats.skipped_total_limit;
        } else if (copy_file_if_exists(candidate.path, destination)) {
            status = "copied";
            ++stats.copied;
            stats.copied_bytes += candidate.size;
        } else {
            status = "copy_failed";
        }

        index << narrow_utf8(candidate.source) << "\t"
              << narrow_utf8(candidate.relative) << "\t"
              << candidate.size << "\t" << utc_time(candidate.modified)
              << "\t" << status << "\r\n";
    }
    write_utf8_file(join_path(files_dir, L"recent_index.txt"),
                    index.str());

    if (include_registry) {
        std::ostringstream recent_docs;
        recent_docs << "registry_path\tvalue_name\tvalue\r\n";
        collect_recent_docs_registry(recent_docs, stats.registry_entries);
        write_utf8_file(
            join_path(files_dir, L"windows_recent_docs.txt"),
            recent_docs.str());

        std::ostringstream office;
        office << "registry_path\tvalue_name\tvalue\r\n";
        collect_office_registry(office, stats.registry_entries);
        write_utf8_file(join_path(files_dir, L"office_recent.txt"),
                        office.str());
    }

    if (include_registry) {
        wchar_t recent[MAX_PATH] = {};
        if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_RECENT, nullptr, 0,
                                       recent))) {
            copy_recent_shortcuts(
                recent, join_path(files_dir, L"windows_recent"), stats);
            const std::wstring recent_path(recent);
            const std::wstring jump_destination =
                join_path(files_dir, L"jump_lists");
            copy_jump_lists(
                join_path(recent_path, L"AutomaticDestinations"),
                join_path(jump_destination, L"AutomaticDestinations"), stats);
            copy_jump_lists(
                join_path(recent_path, L"CustomDestinations"),
                join_path(jump_destination, L"CustomDestinations"), stats);
        }
    }

    return stats;
}

RecentFilesStats collect_recent_files(const std::wstring& out_dir) {
    std::vector<RecentFileSource> sources = {
        {L"Desktop", get_known_folder(CSIDL_DESKTOPDIRECTORY)},
        {L"Documents", get_known_folder(CSIDL_PERSONAL)}
    };
    const std::wstring profile = get_known_folder(CSIDL_PROFILE);
    if (!profile.empty()) {
        sources.push_back({L"Downloads", join_path(profile, L"Downloads")});
    }

    const wchar_t* cloud_variables[] = {
        L"OneDrive", L"OneDriveConsumer", L"OneDriveCommercial"
    };
    for (const wchar_t* variable : cloud_variables) {
        wchar_t value[32768] = {};
        const DWORD length = GetEnvironmentVariableW(
            variable, value, std::size(value));
        if (length > 0 && length < std::size(value)) {
            sources.push_back({L"OneDrive", value});
        }
    }
    return collect_recent_files_from(out_dir, sources, true);
}
