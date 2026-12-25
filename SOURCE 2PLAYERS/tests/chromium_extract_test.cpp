#include "../browser_inventory.h"
#include "../chromium_extract.h"
#include "../file_utils.h"
#include "../sqlite_util.h"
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
    const std::wstring profile =
        join_path(root, L"browser\\raw\\Test Browser\\Default");

    bool ok = true;
    ok &= expect(ensure_directory(join_path(profile, L"Network")),
                 "profile network directory");
    ok &= expect(write_utf8_file(join_path(profile, L"Preferences"), "{}"),
                 "preferences fixture");
    ok &= expect(
        fixture::create_sqlite(
            join_path(join_path(profile, L"Network"), L"Cookies"),
            "CREATE TABLE cookies(host_key TEXT,name TEXT,path TEXT,"
            "value TEXT,encrypted_value BLOB,expires_utc INTEGER,"
            "is_secure INTEGER,is_httponly INTEGER);"
            "INSERT INTO cookies VALUES"
            "('.example.test','sid','/','fixture',NULL,123,1,1);"),
        "cookie database");
    ok &= expect(
        backup_sqlite_database(
            join_path(join_path(profile, L"Network"), L"Cookies"),
            join_path(profile, L"cookies_backup.db")),
        "sqlite backup succeeds");
    ok &= expect(
        fixture::create_sqlite(
            join_path(profile, L"History"),
            "CREATE TABLE urls(url TEXT,title TEXT,last_visit_time INTEGER,"
            "visit_count INTEGER);"
            "INSERT INTO urls VALUES"
            "('https://example.test/','Example',100,2);"),
        "history database");

    const ChromiumDatabaseStats first =
        extract_chromium_databases(root, root);
    ok &= expect(first.profiles == 1, "one chromium profile");
    ok &= expect(first.cookies == 1, "one chromium cookie");
    ok &= expect(first.history == 1, "one chromium history entry");

    const ChromiumDatabaseStats second =
        extract_chromium_databases(root, root);
    ok &= expect(second.cookies == 0, "cookie report deduplicates");
    ok &= expect(second.history == 0, "history report deduplicates");

    const BrowserInventoryStats inventory =
        write_browser_inventory(root, root);
    ok &= expect(inventory.chromium_profiles == 1,
                 "inventory sees chromium profile");
    ok &= expect(delete_tree(root), "chromium fixture cleanup");

    if (ok) std::cout << "chromium_extract_test: PASS\n";
    return ok ? 0 : 1;
}
