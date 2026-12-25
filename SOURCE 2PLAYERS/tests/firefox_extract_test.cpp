#include "../browser_inventory.h"
#include "../file_utils.h"
#include "../firefox_extract.h"
#include "sqlite_fixture.h"

#include <iostream>
#include <string>

namespace {

bool expect(bool condition, const char* message) {
    if (condition) return true;
    std::cerr << "FAIL: " << message << "\n";
    return false;
}

}  // namespace

int main() {
    const std::wstring root = fixture::unique_temp_directory();
    if (root.empty()) return 1;
    const std::wstring profile = join_path(root, L"FF_Firefox_test");

    bool ok = true;
    ok &= expect(ensure_directory(profile), "firefox profile directory");
    ok &= expect(
        fixture::create_sqlite(
            join_path(profile, L"cookies.sqlite"),
            "CREATE TABLE moz_cookies(host TEXT,name TEXT,path TEXT,"
            "value TEXT,expiry INTEGER,isSecure INTEGER,isHttpOnly INTEGER);"
            "INSERT INTO moz_cookies VALUES"
            "('.example.test','sid','/','fixture',123,1,1);"),
        "firefox cookies");
    ok &= expect(
        fixture::create_sqlite(
            join_path(profile, L"places.sqlite"),
            "CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,"
            "title TEXT,last_visit_date INTEGER,visit_count INTEGER);"
            "CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY,type INTEGER,"
            "fk INTEGER,title TEXT);"
            "INSERT INTO moz_places VALUES"
            "(1,'https://example.test/','Example',100,2);"
            "INSERT INTO moz_bookmarks VALUES"
            "(1,1,1,'Example Bookmark');"),
        "firefox places");

    const FirefoxDatabaseStats first =
        extract_firefox_databases(root, root);
    ok &= expect(first.profiles == 1, "one firefox profile");
    ok &= expect(first.cookies == 1, "one firefox cookie");
    ok &= expect(first.history == 1, "one firefox history entry");
    ok &= expect(first.bookmarks == 1, "one firefox bookmark");

    const FirefoxDatabaseStats second =
        extract_firefox_databases(root, root);
    ok &= expect(second.cookies == 0, "firefox cookie deduplicates");
    ok &= expect(second.history == 0, "firefox history deduplicates");
    ok &= expect(second.bookmarks == 0, "firefox bookmark deduplicates");

    const BrowserInventoryStats inventory =
        write_browser_inventory(root, root);
    ok &= expect(inventory.firefox_profiles == 1,
                 "inventory sees firefox profile");
    ok &= expect(delete_tree(root), "firefox fixture cleanup");

    if (ok) std::cout << "firefox_extract_test: PASS\n";
    return ok ? 0 : 1;
}
