#include "../browser_extensions.h"
#include "../file_utils.h"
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
    const std::wstring chromium = join_path(
        root, L"browser\\raw\\Test\\Default\\Extensions\\abcdef\\1.0");
    const std::wstring firefox = join_path(root, L"FF_Firefox_test");

    bool ok = true;
    ok &= expect(ensure_directory(chromium), "chromium extension directory");
    ok &= expect(ensure_directory(firefox), "firefox profile directory");
    ok &= expect(
        write_utf8_file(
            join_path(chromium, L"manifest.json"),
            R"({"name":"Fixture Extension","version":"1.0","description":"fixture","permissions":["storage","tabs"],"host_permissions":["https://example.test/*"]})"),
        "chromium manifest");
    ok &= expect(
        write_utf8_file(
            join_path(firefox, L"extensions.json"),
            R"([{"id":"fixture@example.test","name":"Firefox Fixture","version":"2.0","description":"fixture","type":"extension","active":true}])"),
        "firefox extensions");

    const BrowserExtensionStats stats =
        collect_browser_extensions(root, root);
    ok &= expect(stats.chromium == 1, "one chromium extension");
    ok &= expect(stats.firefox == 1, "one firefox extension");
    ok &= expect(file_exists(join_path(root, L"browser\\extensions.txt")),
                 "extension inventory exists");
    ok &= expect(delete_tree(root), "extension fixture cleanup");

    if (ok) std::cout << "browser_extensions_test: PASS\n";
    return ok ? 0 : 1;
}
