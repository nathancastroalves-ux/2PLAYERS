#ifndef SQLITE_FIXTURE_H
#define SQLITE_FIXTURE_H

#include "../file_utils.h"

#include <windows.h>

#include <string>

namespace fixture {

struct sqlite3;

using OpenFn = int (*)(const char*, sqlite3**, int, const char*);
using CloseFn = int (*)(sqlite3*);
using ExecFn = int (*)(sqlite3*, const char*, int (*)(void*, int, char**,
                                                     char**),
                       void*, char**);
using FreeFn = void (*)(void*);

inline bool create_sqlite(const std::wstring& path,
                          const std::string& statements) {
    HMODULE library = LoadLibraryW(L"winsqlite3.dll");
    if (!library) return false;

    const auto open_v2 = reinterpret_cast<OpenFn>(
        GetProcAddress(library, "sqlite3_open_v2"));
    const auto close = reinterpret_cast<CloseFn>(
        GetProcAddress(library, "sqlite3_close"));
    const auto exec = reinterpret_cast<ExecFn>(
        GetProcAddress(library, "sqlite3_exec"));
    const auto free_memory = reinterpret_cast<FreeFn>(
        GetProcAddress(library, "sqlite3_free"));
    if (!open_v2 || !close || !exec || !free_memory) {
        FreeLibrary(library);
        return false;
    }

    const std::string narrow_path = narrow_utf8(path);
    sqlite3* database = nullptr;
    if (open_v2(narrow_path.c_str(), &database, 6, nullptr) != 0 ||
        !database) {
        FreeLibrary(library);
        return false;
    }

    char* error = nullptr;
    const int result =
        exec(database, statements.c_str(), nullptr, nullptr, &error);
    if (error) free_memory(error);
    close(database);
    FreeLibrary(library);
    return result == 0;
}

inline std::wstring unique_temp_directory() {
    wchar_t temp[MAX_PATH] = {};
    if (!GetTempPathW(MAX_PATH, temp)) return {};
    wchar_t unique[MAX_PATH] = {};
    if (!GetTempFileNameW(temp, L"gbr", 0, unique)) return {};
    DeleteFileW(unique);
    return unique;
}

}  // namespace fixture

#endif
