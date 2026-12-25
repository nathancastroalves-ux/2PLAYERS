#include "file_utils.h"

#include <shlobj.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdint>
#include <cwctype>
#include <limits>

bool ensure_directory(const std::wstring& path) {
    if (path.empty()) return false;

    std::wstring current;
    current.reserve(path.size());
    for (size_t i = 0; i < path.size(); ++i) {
        current.push_back(path[i]);
        const bool separator = path[i] == L'\\' || path[i] == L'/';
        const bool end = i + 1 == path.size();
        if ((separator && i > 2) || end) {
            CreateDirectoryW(current.c_str(), nullptr);
        }
    }

    return directory_exists(path);
}

bool file_exists(const std::wstring& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           !(attributes & FILE_ATTRIBUTE_DIRECTORY);
}

bool directory_exists(const std::wstring& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY);
}

std::wstring join_path(const std::wstring& left, const std::wstring& right) {
    if (left.empty()) return right;
    if (right.empty()) return left;
    if (left.back() == L'\\' || left.back() == L'/') return left + right;
    return left + L"\\" + right;
}

std::wstring get_known_folder(int csidl) {
    wchar_t path[MAX_PATH] = {};
    if (FAILED(SHGetFolderPathW(nullptr, csidl, nullptr, 0, path))) return {};
    return path;
}

std::string narrow_utf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int size = WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
        nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string result(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
        result.data(), size, nullptr, nullptr);
    return result;
}

std::wstring widen_utf8(const std::string& value) {
    if (value.empty()) return {};
    const int size = MultiByteToWideChar(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (size <= 0) return {};
    std::wstring result(static_cast<size_t>(size), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
        result.data(), size);
    return result;
}

bool read_all_bytes(const std::wstring& path, std::vector<BYTE>& out) {
    out.clear();
    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 ||
        static_cast<uint64_t>(size.QuadPart) > SIZE_MAX) {
        CloseHandle(file);
        return false;
    }

    out.resize(static_cast<size_t>(size.QuadPart));
    DWORD total = 0;
    while (total < out.size()) {
        const DWORD remaining = static_cast<DWORD>(
            std::min<size_t>(out.size() - total, 1u << 20));
        DWORD read = 0;
        if (!ReadFile(file, out.data() + total, remaining, &read, nullptr) ||
            read == 0) {
            CloseHandle(file);
            out.clear();
            return false;
        }
        total += read;
    }
    CloseHandle(file);
    return true;
}

bool write_utf8_file(const std::wstring& path, const std::string& content) {
    const std::wstring parent = path.substr(0, path.find_last_of(L"\\/"));
    if (!parent.empty() && !ensure_directory(parent)) return false;

    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;

    size_t offset = 0;
    bool ok = true;
    while (offset < content.size()) {
        const DWORD remaining = static_cast<DWORD>(
            std::min<size_t>(content.size() - offset,
                             std::numeric_limits<DWORD>::max()));
        DWORD written = 0;
        if (!WriteFile(file, content.data() + offset, remaining, &written,
                       nullptr) ||
            written == 0) {
            ok = false;
            break;
        }
        offset += written;
    }
    CloseHandle(file);
    return ok && offset == content.size();
}

bool append_utf8_file(const std::wstring& path, const std::string& content) {
    if (content.empty()) return true;
    const std::wstring parent = path.substr(0, path.find_last_of(L"\\/"));
    if (!parent.empty() && !ensure_directory(parent)) return false;

    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA,
                              FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;

    size_t offset = 0;
    bool ok = true;
    while (offset < content.size()) {
        const DWORD remaining = static_cast<DWORD>(
            std::min<size_t>(content.size() - offset,
                             std::numeric_limits<DWORD>::max()));
        DWORD written = 0;
        if (!WriteFile(file, content.data() + offset, remaining, &written,
                       nullptr) ||
            written == 0) {
            ok = false;
            break;
        }
        offset += written;
    }
    CloseHandle(file);
    return ok && offset == content.size();
}

bool copy_file_if_exists(const std::wstring& source,
                         const std::wstring& destination) {
    if (!file_exists(source)) return false;
    const std::wstring parent =
        destination.substr(0, destination.find_last_of(L"\\/"));
    if (!parent.empty() && !ensure_directory(parent)) return false;
    if (CopyFileW(source.c_str(), destination.c_str(), FALSE)) return true;

    HANDLE input = CreateFileW(
        source.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (input == INVALID_HANDLE_VALUE) return false;
    HANDLE output = CreateFileW(
        destination.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (output == INVALID_HANDLE_VALUE) {
        CloseHandle(input);
        return false;
    }

    std::vector<BYTE> buffer(1 << 20);
    bool success = true;
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(input, buffer.data(), static_cast<DWORD>(buffer.size()),
                      &read, nullptr)) {
            success = false;
            break;
        }
        if (read == 0) break;
        DWORD written = 0;
        if (!WriteFile(output, buffer.data(), read, &written, nullptr) ||
            written != read) {
            success = false;
            break;
        }
    }
    CloseHandle(output);
    CloseHandle(input);
    if (!success) DeleteFileW(destination.c_str());
    return success;
}

size_t copy_directory(const std::wstring& source,
                      const std::wstring& destination) {
    if (!directory_exists(source) || !ensure_directory(destination)) return 0;

    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(join_path(source, L"*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return 0;

    size_t copied = 0;
    do {
        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0) {
            continue;
        }
        if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;

        const std::wstring source_entry = join_path(source, data.cFileName);
        const std::wstring destination_entry =
            join_path(destination, data.cFileName);
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            copied += copy_directory(source_entry, destination_entry);
        } else if (copy_file_if_exists(source_entry, destination_entry)) {
            ++copied;
        }
    } while (FindNextFileW(find, &data));
    FindClose(find);
    return copied;
}

bool terminate_processes_by_name(const std::wstring& exe_name) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    bool terminated = false;
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, exe_name.c_str()) != 0) continue;

            HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE,
                                         entry.th32ProcessID);
            if (!process) continue;
            if (TerminateProcess(process, 0)) terminated = true;
            CloseHandle(process);
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    if (terminated) Sleep(750);
    return terminated;
}

uint64_t file_size_bytes(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA data = {};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data) ||
        (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        return 0;
    }
    return (static_cast<uint64_t>(data.nFileSizeHigh) << 32) |
           data.nFileSizeLow;
}

static std::wstring absolute_path(const std::wstring& path) {
    if (path.empty()) return {};

    const DWORD required =
        GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (required == 0) return {};

    std::wstring result(required, L'\0');
    const DWORD written =
        GetFullPathNameW(path.c_str(), required, result.data(), nullptr);
    if (written == 0 || written >= required) return {};
    result.resize(written);

    while (result.size() > 3 &&
           (result.back() == L'\\' || result.back() == L'/')) {
        result.pop_back();
    }
    return result;
}

bool path_is_within(const std::wstring& child, const std::wstring& parent) {
    const std::wstring child_path = absolute_path(child);
    const std::wstring parent_path = absolute_path(parent);
    if (child_path.empty() || parent_path.empty() ||
        child_path.size() < parent_path.size()) {
        return false;
    }

    if (_wcsnicmp(child_path.c_str(), parent_path.c_str(),
                  parent_path.size()) != 0) {
        return false;
    }
    return child_path.size() == parent_path.size() ||
           child_path[parent_path.size()] == L'\\' ||
           child_path[parent_path.size()] == L'/';
}

bool delete_tree(const std::wstring& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND ||
               error == ERROR_PATH_NOT_FOUND;
    }
    if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        return (attributes & FILE_ATTRIBUTE_DIRECTORY)
            ? RemoveDirectoryW(path.c_str())
            : DeleteFileW(path.c_str());
    }
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        return DeleteFileW(path.c_str()) != FALSE;
    }

    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(join_path(path, L"*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) {
        return GetLastError() == ERROR_FILE_NOT_FOUND;
    }

    bool success = true;
    do {
        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0) {
            continue;
        }
        if (!delete_tree(join_path(path, data.cFileName))) {
            success = false;
        }
    } while (FindNextFileW(find, &data));
    FindClose(find);

    return success && RemoveDirectoryW(path.c_str());
}
