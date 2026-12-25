#include "sqlite_util.h"
#include "file_utils.h"

#include <windows.h>

#include <algorithm>
#include <utility>

namespace {

struct sqlite3;
struct sqlite3_stmt;

constexpr int kSqliteOk = 0;
constexpr int kSqliteRow = 100;
constexpr int kSqliteDone = 101;
constexpr int kSqliteOpenReadOnly = 0x00000001;

using OpenV2Fn = int (*)(const char*, sqlite3**, int, const char*);
using CloseFn = int (*)(sqlite3*);
using PrepareV2Fn = int (*)(sqlite3*, const char*, int, sqlite3_stmt**,
                            const char**);
using StepFn = int (*)(sqlite3_stmt*);
using FinalizeFn = int (*)(sqlite3_stmt*);
using ColumnCountFn = int (*)(sqlite3_stmt*);
using ColumnTypeFn = int (*)(sqlite3_stmt*, int);
using ColumnInt64Fn = int64_t (*)(sqlite3_stmt*, int);
using ColumnTextFn = const unsigned char* (*)(sqlite3_stmt*, int);
using ColumnBlobFn = const void* (*)(sqlite3_stmt*, int);
using ColumnBytesFn = int (*)(sqlite3_stmt*, int);
struct sqlite3_backup;
using BackupInitFn = sqlite3_backup* (*)(sqlite3*, const char*,
                                        sqlite3*, const char*);
using BackupStepFn = int (*)(sqlite3_backup*, int);
using BackupFinishFn = int (*)(sqlite3_backup*);

struct SqliteApi {
    HMODULE library = nullptr;
    OpenV2Fn open_v2 = nullptr;
    CloseFn close = nullptr;
    PrepareV2Fn prepare_v2 = nullptr;
    StepFn step = nullptr;
    FinalizeFn finalize = nullptr;
    ColumnCountFn column_count = nullptr;
    ColumnTypeFn column_type = nullptr;
    ColumnInt64Fn column_int64 = nullptr;
    ColumnTextFn column_text = nullptr;
    ColumnBlobFn column_blob = nullptr;
    ColumnBytesFn column_bytes = nullptr;
    BackupInitFn backup_init = nullptr;
    BackupStepFn backup_step = nullptr;
    BackupFinishFn backup_finish = nullptr;

    SqliteApi() {
        library = LoadLibraryW(L"winsqlite3.dll");
        if (!library) return;
        open_v2 = reinterpret_cast<decltype(open_v2)>(
            GetProcAddress(library, "sqlite3_open_v2"));
        close = reinterpret_cast<decltype(close)>(
            GetProcAddress(library, "sqlite3_close"));
        prepare_v2 = reinterpret_cast<decltype(prepare_v2)>(
            GetProcAddress(library, "sqlite3_prepare_v2"));
        step = reinterpret_cast<decltype(step)>(
            GetProcAddress(library, "sqlite3_step"));
        finalize = reinterpret_cast<decltype(finalize)>(
            GetProcAddress(library, "sqlite3_finalize"));
        column_count = reinterpret_cast<decltype(column_count)>(
            GetProcAddress(library, "sqlite3_column_count"));
        column_type = reinterpret_cast<decltype(column_type)>(
            GetProcAddress(library, "sqlite3_column_type"));
        column_int64 = reinterpret_cast<decltype(column_int64)>(
            GetProcAddress(library, "sqlite3_column_int64"));
        column_text = reinterpret_cast<decltype(column_text)>(
            GetProcAddress(library, "sqlite3_column_text"));
        column_blob = reinterpret_cast<decltype(column_blob)>(
            GetProcAddress(library, "sqlite3_column_blob"));
        column_bytes = reinterpret_cast<decltype(column_bytes)>(
            GetProcAddress(library, "sqlite3_column_bytes"));
        backup_init = reinterpret_cast<decltype(backup_init)>(
            GetProcAddress(library, "sqlite3_backup_init"));
        backup_step = reinterpret_cast<decltype(backup_step)>(
            GetProcAddress(library, "sqlite3_backup_step"));
        backup_finish = reinterpret_cast<decltype(backup_finish)>(
            GetProcAddress(library, "sqlite3_backup_finish"));
    }

    ~SqliteApi() {
        if (library) FreeLibrary(library);
    }

    bool available() const {
        return open_v2 && close && prepare_v2 && step && finalize &&
               column_count && column_type && column_int64 &&
               column_text && column_blob && column_bytes;
    }
};

SqliteApi& api() {
    static SqliteApi instance;
    return instance;
}

bool backup_sqlite_database_impl(const std::wstring& source,
                                 const std::wstring& destination) {
    SqliteApi& sqlite = api();
    if (!sqlite.available() || !sqlite.backup_init ||
        !sqlite.backup_step || !sqlite.backup_finish) {
        return false;
    }
    const std::wstring parent =
        destination.substr(0, destination.find_last_of(L"\\/"));
    if (!parent.empty()) ensure_directory(parent);

    const std::string source_path = narrow_utf8(source);
    const std::string destination_path = narrow_utf8(destination);
    if (source_path.empty() || destination_path.empty()) return false;
    DeleteFileW(destination.c_str());

    sqlite3* source_db = nullptr;
    sqlite3* destination_db = nullptr;
    if (sqlite.open_v2(source_path.c_str(), &source_db,
                       kSqliteOpenReadOnly, nullptr) != kSqliteOk ||
        !source_db) {
        return false;
    }
    if (sqlite.open_v2(destination_path.c_str(), &destination_db,
                       0x00000002 | 0x00000004, nullptr) != kSqliteOk ||
        !destination_db) {
        sqlite.close(source_db);
        return false;
    }

    sqlite3_backup* backup =
        sqlite.backup_init(destination_db, "main", source_db, "main");
    bool success = backup != nullptr;
    if (backup) {
        int result = 0;
        int attempts = 0;
        do {
            result = sqlite.backup_step(backup, 256);
            if (result == 5) {
                Sleep(10);
                ++attempts;
            }
        } while (result == 5 && attempts < 100);
        success = result == kSqliteDone;
        sqlite.backup_finish(backup);
    }
    sqlite.close(destination_db);
    sqlite.close(source_db);
    if (!success) DeleteFileW(destination.c_str());
    return success;
}

}  // namespace

bool backup_sqlite_database(const std::wstring& source,
                            const std::wstring& destination) {
    return backup_sqlite_database_impl(source, destination);
}

bool query_sqlite(const std::wstring& path, const std::string& sql,
                  const SqliteRowCallback& callback) {
    SqliteApi& sqlite = api();
    if (!sqlite.available() || path.empty() || sql.empty()) return false;

    const std::string narrow_path = narrow_utf8(path);
    if (narrow_path.empty()) return false;

    sqlite3* database = nullptr;
    if (sqlite.open_v2(narrow_path.c_str(), &database, kSqliteOpenReadOnly,
                       nullptr) != kSqliteOk ||
        !database) {
        return false;
    }

    sqlite3_stmt* statement = nullptr;
    const int prepared =
        sqlite.prepare_v2(database, sql.c_str(), -1, &statement, nullptr);
    if (prepared != kSqliteOk || !statement) {
        sqlite.close(database);
        return false;
    }

    bool continued = true;
    int result = kSqliteOk;
    while ((result = sqlite.step(statement)) == kSqliteRow) {
        const int count = sqlite.column_count(statement);
        SqliteRow row;
        row.reserve(static_cast<size_t>(std::max(count, 0)));
        for (int column = 0; column < count; ++column) {
            SqliteValue value;
            switch (sqlite.column_type(statement, column)) {
                case 1:
                    value.type = SqliteValueType::Integer;
                    value.integer =
                        sqlite.column_int64(statement, column);
                    break;
                case 2:
                    value.type = SqliteValueType::Real;
                    break;
                case 3: {
                    value.type = SqliteValueType::Text;
                    const unsigned char* text =
                        sqlite.column_text(statement, column);
                    const int bytes = sqlite.column_bytes(statement, column);
                    if (text && bytes > 0) {
                        value.text.assign(
                            reinterpret_cast<const char*>(text),
                            static_cast<size_t>(bytes));
                    }
                    break;
                }
                case 4: {
                    value.type = SqliteValueType::Blob;
                    const void* blob =
                        sqlite.column_blob(statement, column);
                    const int bytes = sqlite.column_bytes(statement, column);
                    if (blob && bytes > 0) {
                        const auto* begin =
                            static_cast<const unsigned char*>(blob);
                        value.blob.assign(begin, begin + bytes);
                    }
                    break;
                }
                default:
                    value.type = SqliteValueType::Null;
                    break;
            }
            row.push_back(std::move(value));
        }
        continued = callback(row);
        if (!continued) break;
    }

    const bool success = result == kSqliteDone || result == kSqliteRow;
    sqlite.finalize(statement);
    sqlite.close(database);
    return success;
}
