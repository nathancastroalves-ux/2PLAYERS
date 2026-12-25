#include "firefox_extract.h"
#include "file_utils.h"
#include "report_writer.h"
#include "sqlite_util.h"

#include <string>

namespace {

std::string sanitize(std::string value) {
    for (char& ch : value) {
        if (ch == '\r' || ch == '\n' || ch == '\t') ch = ' ';
    }
    return value;
}

std::string text_value(const SqliteValue& value) {
    if (value.type == SqliteValueType::Text) return value.text;
    if (value.type == SqliteValueType::Integer) {
        return std::to_string(value.integer);
    }
    return {};
}

bool starts_with(const std::wstring& value, const wchar_t* prefix) {
    const size_t length = wcslen(prefix);
    return value.size() >= length &&
           _wcsnicmp(value.c_str(), prefix, length) == 0;
}

}  // namespace

FirefoxDatabaseStats extract_firefox_databases(
    const std::wstring& source_dir,
    const std::wstring& out_dir) {
    FirefoxDatabaseStats stats;
    ReportWriter cookie_writer(out_dir, XOBFW(L"cookies.txt"));
    ReportWriter history_writer(out_dir, L"firefox_history.txt");
    ReportWriter bookmark_writer(out_dir, L"firefox_bookmarks.txt");

    WIN32_FIND_DATAW data = {};
    HANDLE find =
        FindFirstFileW(join_path(source_dir, L"FF_*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return stats;

    do {
        if (!(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            continue;
        }
        const std::wstring profile_name = data.cFileName;
        if (!starts_with(profile_name, L"FF_")) continue;

        const std::wstring profile =
            join_path(source_dir, profile_name);
        const std::wstring label =
            profile_name.substr(3);
        const std::string narrow_label = narrow_utf8(label);
        ++stats.profiles;

        query_sqlite(
            join_path(profile, XOBFW(L"cookies.sqlite")),
            OBF("SELECT host,name,path,value,expiry,isSecure,isHttpOnly "
            "FROM moz_cookies"),
            [&](const SqliteRow& row) {
                if (row.size() < 7) return true;
                const std::string host = text_value(row[0]);
                const std::string name = text_value(row[1]);
                const std::string value = text_value(row[3]);
                if (host.empty() || name.empty() || value.empty()) {
                    return true;
                }
                if (cookie_writer.append(
                        "[" + narrow_label + "] " + sanitize(host) + "\t" +
                        sanitize(text_value(row[2])) + "\t" +
                        text_value(row[5]) + "\t" + text_value(row[6]) +
                        "\t" + text_value(row[4]) + "\t" +
                        sanitize(name) + "\t" + sanitize(value))) {
                    ++stats.cookies;
                }
                return true;
            });

        query_sqlite(
            join_path(profile, L"places.sqlite"),
            "SELECT url,title,last_visit_date,visit_count FROM moz_places "
            "WHERE last_visit_date IS NOT NULL "
            "ORDER BY last_visit_date DESC LIMIT 2000",
            [&](const SqliteRow& row) {
                if (row.size() < 4) return true;
                const std::string url = text_value(row[0]);
                if (url.empty()) return true;
                if (history_writer.append(
                        "[" + narrow_label + "] " +
                        sanitize(text_value(row[2])) + " | " +
                        text_value(row[3]) + " | " +
                        sanitize(text_value(row[1])) + " | " +
                        sanitize(url))) {
                    ++stats.history;
                }
                return true;
            });

        query_sqlite(
            join_path(profile, L"places.sqlite"),
            "SELECT b.title,p.url FROM moz_bookmarks b "
            "JOIN moz_places p ON p.id=b.fk "
            "WHERE b.type=1 AND p.url IS NOT NULL",
            [&](const SqliteRow& row) {
                if (row.size() < 2) return true;
                const std::string url = text_value(row[1]);
                if (url.empty()) return true;
                if (bookmark_writer.append(
                        "[" + narrow_label + "] " +
                        sanitize(text_value(row[0])) + " | " +
                        sanitize(url))) {
                    ++stats.bookmarks;
                }
                return true;
            });
    } while (FindNextFileW(find, &data));
    FindClose(find);
    return stats;
}
