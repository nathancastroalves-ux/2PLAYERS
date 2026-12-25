#ifndef SQLITE_UTIL_H
#define SQLITE_UTIL_H

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

enum class SqliteValueType {
    Null,
    Integer,
    Real,
    Text,
    Blob
};

struct SqliteValue {
    SqliteValueType type = SqliteValueType::Null;
    int64_t integer = 0;
    std::string text;
    std::vector<unsigned char> blob;
};

using SqliteRow = std::vector<SqliteValue>;
using SqliteRowCallback = std::function<bool(const SqliteRow&)>;

bool query_sqlite(const std::wstring& path, const std::string& sql,
                  const SqliteRowCallback& callback);
bool backup_sqlite_database(const std::wstring& source,
                            const std::wstring& destination);

#endif
