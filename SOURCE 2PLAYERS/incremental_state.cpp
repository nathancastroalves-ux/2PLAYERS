#include "incremental_state.h"
#include "crypto.h"
#include "file_utils.h"

#include <windows.h>

#include <cerrno>
#include <cstdlib>
#include <map>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

std::map<std::string, IncrementalEntry> load_state(
    const std::wstring& path) {
    std::map<std::string, IncrementalEntry> result;
    std::vector<BYTE> bytes;
    if (!read_all_bytes(path, bytes)) return result;
    std::string text(bytes.begin(), bytes.end());
    std::istringstream input(text);
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line.rfind("version=", 0) == 0) continue;
        const size_t first = line.find('\t');
        const size_t second =
            first == std::string::npos ? std::string::npos
                                       : line.find('\t', first + 1);
        const size_t third =
            second == std::string::npos
                ? std::string::npos
                : line.find('\t', second + 1);
        if (first == std::string::npos || second == std::string::npos ||
            third == std::string::npos) {
            continue;
        }
        IncrementalEntry entry;
        entry.sha256 = line.substr(0, first);
        entry.key = line.substr(first + 1, second - first - 1);
        const std::string size_text =
            line.substr(second + 1, third - second - 1);
        const std::string modified_text = line.substr(third + 1);
        char* end = nullptr;
        errno = 0;
        const unsigned long long size =
            std::strtoull(size_text.c_str(), &end, 10);
        if (errno != 0 || !end || *end != '\0') continue;
        errno = 0;
        const unsigned long long modified =
            std::strtoull(modified_text.c_str(), &end, 10);
        if (errno != 0 || !end || *end != '\0') continue;
        entry.size = size;
        entry.modified = modified;
        result[entry.key] = entry;
    }
    return result;
}

void enumerate_files(const std::wstring& root,
                     const std::wstring& current,
                     std::vector<std::wstring>& files) {
    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(join_path(current, L"*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0 ||
            (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            continue;
        }
        const std::wstring path = join_path(current, data.cFileName);
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            enumerate_files(root, path, files);
        } else {
            files.push_back(path);
        }
    } while (FindNextFileW(find, &data));
    FindClose(find);
}

std::string path_key(const std::wstring& root,
                     const std::wstring& path) {
    std::wstring relative = path;
    if (path.size() > root.size() &&
        _wcsnicmp(path.c_str(), root.c_str(), root.size()) == 0) {
        relative = path.substr(root.size());
        while (!relative.empty() &&
               (relative.front() == L'\\' || relative.front() == L'/')) {
            relative.erase(relative.begin());
        }
    }
    const std::string utf8 = narrow_utf8(relative);
    const std::vector<BYTE> bytes(utf8.begin(), utf8.end());
    return b64_encode(bytes);
}

}  // namespace

std::wstring default_incremental_state_path() {
    const std::wstring local = get_known_folder(CSIDL_LOCAL_APPDATA);
    if (local.empty()) return {};
    const std::wstring dir =
        join_path(local, L"Microsoft\\Windows");
    ensure_directory(dir);
    return join_path(dir, L"WinUpdateState.txt");
}

IncrementalRun prepare_incremental_snapshot(
    const std::wstring& out_dir,
    const std::wstring& state_path) {
    IncrementalRun run;
    const auto previous = load_state(state_path);
    run.stats.first_run = previous.empty();

    std::vector<std::wstring> files;
    enumerate_files(out_dir, out_dir, files);
    std::ostringstream delta;
    delta << "INCREMENTAL SNAPSHOT\r\n";
    delta << "first_run=" << (run.stats.first_run ? 1 : 0) << "\r\n";

    for (const std::wstring& path : files) {
        ++run.stats.scanned;
        IncrementalEntry entry;
        entry.key = path_key(out_dir, path);
        entry.sha256 = sha256_file(path);
        entry.size = file_size_bytes(path);
        WIN32_FILE_ATTRIBUTE_DATA attributes = {};
        if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard,
                                 &attributes)) {
            entry.modified =
                (static_cast<uint64_t>(
                     attributes.ftLastWriteTime.dwHighDateTime)
                 << 32) |
                attributes.ftLastWriteTime.dwLowDateTime;
        }

        const auto found = previous.find(entry.key);
        const bool unchanged =
            !entry.sha256.empty() && found != previous.end() &&
            found->second.sha256 == entry.sha256;
        if (unchanged) {
            ++run.stats.omitted_unchanged;
            delta << "omitted\t" << narrow_utf8(path) << "\r\n";
            DeleteFileW(path.c_str());
        } else {
            ++run.stats.changed;
            delta << "included\t" << narrow_utf8(path) << "\r\n";
        }
        if (!entry.sha256.empty()) run.state.push_back(std::move(entry));
    }

    delta << "\r\nscanned=" << run.stats.scanned << "\r\n";
    delta << "changed=" << run.stats.changed << "\r\n";
    delta << "omitted_unchanged=" << run.stats.omitted_unchanged
          << "\r\n";
    write_utf8_file(join_path(out_dir, L"DELTA.txt"), delta.str());
    return run;
}

bool commit_incremental_state(
    const std::wstring& state_path,
    const std::vector<IncrementalEntry>& state) {
    if (state_path.empty()) return false;
    std::ostringstream output;
    output << "version=1\r\n";
    for (const IncrementalEntry& entry : state) {
        output << entry.sha256 << "\t" << entry.key << "\t"
               << entry.size << "\t" << entry.modified << "\r\n";
    }
    const bool saved = write_utf8_file(state_path, output.str());
    if (saved) {
        SetFileAttributesW(state_path.c_str(), FILE_ATTRIBUTE_HIDDEN);
    }
    return saved;
}
