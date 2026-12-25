#include "../browser_report.h"
#include "../file_utils.h"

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
    wchar_t temp[MAX_PATH] = {};
    if (!GetTempPathW(MAX_PATH, temp)) return 1;
    wchar_t unique_path[MAX_PATH] = {};
    if (!GetTempFileNameW(temp, L"gbr", 0, unique_path)) return 1;
    DeleteFileW(unique_path);
    const std::wstring root = unique_path;
    const std::wstring profile = join_path(root, L"Chrome\\Default");
    if (!ensure_directory(profile)) return 1;

    bool ok = true;
    ok &= expect(write_utf8_file(
                     join_path(profile, L"cards.json"),
                     R"([{"name":"Example","number":"0000","month":"01","year":"2030","cvc":"000"}])"),
                 "write card fixture");
    ok &= expect(write_utf8_file(
                     join_path(profile, L"cookies.json"),
                     R"([{"host":".example.test","path":"/","is_secure":"1","is_httponly":"1","expires":"1","name":"session","value":"fixture"}])"),
                 "write cookie fixture");
    ok &= expect(write_utf8_file(
                     join_path(profile, L"passwords.json"),
                     R"([{"url":"https://example.test","username":"fixture","password":"fixture"}])"),
                 "write password fixture");
    ok &= expect(write_utf8_file(
                     join_path(profile, L"tokens.json"),
                     R"([{"service":"fixture","token":"fixture"}])"),
                 "write token fixture");
    ok &= expect(has_browser_report_inputs(root),
                 "fixture should look like browser input");

    const BrowserReportStats stats = extract_browser_reports(root, root);
    ok &= expect(stats.cards == 1, "one card extracted");
    ok &= expect(stats.cookies == 1, "one cookie extracted");
    ok &= expect(stats.passwords == 1, "one password extracted");
    ok &= expect(stats.tokens == 1, "one token extracted");
    ok &= expect(delete_tree(root), "fixture cleanup");

    if (ok) std::cout << "browser_report_test: PASS\n";
    return ok ? 0 : 1;
}
