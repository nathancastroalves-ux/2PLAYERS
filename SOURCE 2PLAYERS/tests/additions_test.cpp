#include "../application_sessions.h"
#include "../developer_secrets.h"
#include "../file_utils.h"
#include "../machine_identity.h"
#include "../screenshots.h"
#include "../software_inventory.h"
#include "../windows_vault.h"
#include "sqlite_fixture.h"

#include <iostream>
#include <string>
#include <vector>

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
    const std::wstring output = join_path(root, L"output");
    const std::wstring home = join_path(root, L"home");
    const std::wstring roaming = join_path(root, L"roaming");
    const std::wstring local = join_path(root, L"local");

    bool ok = true;
    ok &= expect(ensure_directory(output), "output directory");
    ok &= expect(ensure_directory(join_path(home, L".aws")),
                 "developer fixture directory");
    ok &= expect(
        write_utf8_file(join_path(join_path(home, L".aws"), L"credentials"),
                        "[fixture]\naws_access_key_id=fixture\n"),
        "developer fixture");
    ok &= expect(ensure_directory(join_path(roaming, L"Slack")),
                 "application fixture directory");
    ok &= expect(
        write_utf8_file(join_path(join_path(roaming, L"Slack"),
                                  L"Preferences"),
                        "{}"),
        "application preferences");
    ok &= expect(
        write_utf8_file(join_path(join_path(roaming, L"Slack"),
                                  L"Local State"),
                        "{}"),
        "application state");

    ok &= expect(collect_machine_identity(output),
                 "machine identity report");
    ok &= expect(collect_software_inventory(output) > 0,
                 "software inventory is non-empty");

    const ScreenshotStats screenshots = capture_screenshots(output);
    ok &= expect(screenshots.desktop || screenshots.foreground,
                 "at least one screenshot captured");

    collect_windows_vault(output, false);
    std::vector<BYTE> bytes;
    ok &= expect(
        read_all_bytes(join_path(output, L"credentials\\windows_vault.txt"),
                       bytes),
        "vault report exists");

    const DeveloperSecretsStats developer =
        collect_developer_secrets_from(home, output, false);
    ok &= expect(developer.files >= 1, "developer secret copied");

    const ApplicationSessionStats applications =
        collect_application_sessions_from(roaming, local, output);
    ok &= expect(applications.applications >= 1,
                 "application session copied");

    ok &= expect(delete_tree(root), "additions fixture cleanup");
    if (ok) std::cout << "additions_test: PASS\n";
    return ok ? 0 : 1;
}
