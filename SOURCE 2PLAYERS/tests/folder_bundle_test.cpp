#include "../file_utils.h"
#include "../folder_bundle.h"
#include "sqlite_fixture.h"

#include <iostream>
#include <string>

namespace {

bool expect(bool condition, const char* message) {
    if (condition) return true;
    std::cerr << "FAIL: " << message << "\n";
    return false;
}

bool extract_zip(const std::wstring& zip,
                 const std::wstring& destination) {
    wchar_t system_dir[MAX_PATH] = {};
    if (!GetSystemDirectoryW(system_dir, MAX_PATH) ||
        !ensure_directory(destination)) {
        return false;
    }
    const std::wstring tar =
        std::wstring(system_dir) + L"\\tar.exe";
    std::wstring arguments =
        L"\"" + tar + L"\" -xf \"" + zip + L"\" -C \"" +
        destination + L"\"";
    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESHOWWINDOW;
    startup.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION process = {};
    if (!CreateProcessW(tar.c_str(), arguments.data(), nullptr, nullptr,
                        FALSE, CREATE_NO_WINDOW, nullptr, nullptr,
                        &startup, &process)) {
        return false;
    }
    const DWORD wait = WaitForSingleObject(process.hProcess, 30000);
    DWORD exit_code = 1;
    if (wait == WAIT_OBJECT_0) {
        GetExitCodeProcess(process.hProcess, &exit_code);
    } else {
        TerminateProcess(process.hProcess, ERROR_TIMEOUT);
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return wait == WAIT_OBJECT_0 && exit_code == 0;
}

}  // namespace

int main() {
    const std::wstring root = fixture::unique_temp_directory();
    if (root.empty()) return 1;
    const std::wstring source = join_path(root, L"source");
    const std::wstring bundles = join_path(root, L"bundles");

    bool ok = true;
    const wchar_t* groups[] = {
        L"browser", L"credentials", L"screen", L"system", L"software"
    };
    for (const wchar_t* group : groups) {
        const std::wstring path = join_path(source, group);
        ok &= expect(ensure_directory(path), "fixture group");
        ok &= expect(write_utf8_file(
                         join_path(path, L"fixture.txt"), "fixture"),
                     "fixture file");
    }
    ok &= expect(ensure_directory(join_path(source, L"credentials\\.ssh")),
                 "hidden fixture directory");
    ok &= expect(
        write_utf8_file(join_path(source, L"credentials\\.ssh\\id_test"),
                        "fixture"),
        "hidden fixture file");
    ok &= expect(ensure_directory(join_path(source, L".hidden_root")),
                 "top-level hidden fixture directory");
    ok &= expect(
        write_utf8_file(join_path(source, L".hidden_root\\fixture.txt"),
                        "fixture"),
        "top-level hidden fixture file");

    std::vector<FolderBundleArchive> archives;
    ok &= expect(create_folder_bundle(source, bundles, 16ull * 1024ull * 1024ull,
                                      19ull * 1024ull * 1024ull, archives),
                 "bundle creation");
    ok &= expect(archives.size() == 1, "small tree packs into one ZIP");
    ok &= expect(!archives.empty() &&
                     archives[0].upload_name.find(L"grabbado 1 - ") == 0 &&
                     archives[0].upload_name.find(L"Browser") !=
                         std::wstring::npos,
                 "descriptive ZIP name");
    ok &= expect(!archives.empty() && archives[0].bytes <=
                     19ull * 1024ull * 1024ull,
                 "ZIP is below size limit");
    ok &= expect(!archives.empty() && archives[0].groups.size() >= 5,
                 "multiple folders packed together");

    if (!archives.empty()) {
        const std::wstring extracted = join_path(root, L"extracted");
        ok &= expect(extract_zip(archives[0].path, extracted),
                     "ZIP extracts successfully");
        ok &= expect(
            file_exists(join_path(extracted, L"browser\\fixture.txt")),
            "browser content present");
        ok &= expect(
            file_exists(join_path(extracted, L"credentials\\.ssh\\id_test")),
            "hidden content present");
        ok &= expect(
            file_exists(join_path(extracted, L".hidden_root\\fixture.txt")),
            "top-level hidden content present");
        ok &= expect(
            file_exists(join_path(extracted, L"ARCHIVE_CONTENTS.txt")),
            "archive description present");
    }

    ok &= expect(delete_tree(root), "bundle fixture cleanup");
    if (ok) std::cout << "folder_bundle_test: PASS\n";
    return ok ? 0 : 1;
}
