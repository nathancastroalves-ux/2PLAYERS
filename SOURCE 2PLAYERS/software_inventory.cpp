#include "software_inventory.h"
#include "file_utils.h"

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <iterator>
#include <set>
#include <string>
#include <vector>

namespace {

std::string clean(std::string value) {
    for (char& ch : value) {
        if (ch == '\r' || ch == '\n' || ch == '\t') ch = ' ';
    }
    return value;
}

std::wstring registry_string(HKEY key, const wchar_t* name) {
    DWORD type = 0;
    DWORD bytes = 0;
    if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes) !=
            ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || bytes == 0) {
        return {};
    }

    std::vector<wchar_t> value(bytes / sizeof(wchar_t) + 1);
    if (RegQueryValueExW(key, name, nullptr, &type,
                         reinterpret_cast<BYTE*>(value.data()),
                         &bytes) != ERROR_SUCCESS) {
        return {};
    }
    value[bytes / sizeof(wchar_t)] = L'\0';
    return value.data();
}

DWORD registry_dword(HKEY key, const wchar_t* name) {
    DWORD type = 0;
    DWORD value = 0;
    DWORD bytes = sizeof(value);
    if (RegQueryValueExW(key, name, nullptr, &type,
                         reinterpret_cast<BYTE*>(&value),
                         &bytes) != ERROR_SUCCESS ||
        type != REG_DWORD) {
        return 0;
    }
    return value;
}

void scan_uninstall_root(HKEY root, const wchar_t* subkey,
                         REGSAM view, std::set<std::string>& seen,
                         std::string& output, size_t& count) {
    HKEY uninstall = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | view, &uninstall) !=
        ERROR_SUCCESS) {
        return;
    }

    for (DWORD index = 0;; ++index) {
        wchar_t name[512] = {};
        DWORD name_length = std::size(name);
        const LONG enumerated = RegEnumKeyExW(
            uninstall, index, name, &name_length, nullptr, nullptr,
            nullptr, nullptr);
        if (enumerated == ERROR_NO_MORE_ITEMS) break;
        if (enumerated != ERROR_SUCCESS) continue;

        HKEY item = nullptr;
        if (RegOpenKeyExW(uninstall, name, 0, KEY_READ | view, &item) !=
            ERROR_SUCCESS) {
            continue;
        }

        const std::wstring display = registry_string(item, L"DisplayName");
        if (display.empty() || registry_dword(item, L"SystemComponent") == 1) {
            RegCloseKey(item);
            continue;
        }

        const std::string package = clean(narrow_utf8(display));
        const std::string version =
            clean(narrow_utf8(registry_string(item, L"DisplayVersion")));
        const std::string publisher =
            clean(narrow_utf8(registry_string(item, L"Publisher")));
        const std::string location =
            clean(narrow_utf8(registry_string(item, L"InstallLocation")));
        const std::string install_date =
            clean(narrow_utf8(registry_string(item, L"InstallDate")));
        const DWORD estimated_kb = registry_dword(item, L"EstimatedSize");
        const DWORD source = root == HKEY_LOCAL_MACHINE ? 1u : 2u;

        std::string key_text = package + "|" + version + "|" + publisher;
        std::transform(key_text.begin(), key_text.end(), key_text.begin(),
                       [](unsigned char ch) {
                           return static_cast<char>(std::tolower(ch));
                       });
        if (!seen.insert(key_text).second) {
            RegCloseKey(item);
            continue;
        }

        output += package + "\t" + version + "\t" + publisher + "\t" +
                  location + "\t" + install_date + "\t" +
                  std::to_string(estimated_kb) + "KB\t" +
                  std::to_string(source) + "\r\n";
        ++count;
        RegCloseKey(item);
    }
    RegCloseKey(uninstall);
}

}  // namespace

size_t collect_software_inventory(const std::wstring& out_dir) {
    const std::wstring software_dir = join_path(out_dir, L"software");
    if (!ensure_directory(software_dir)) return 0;

    std::string output =
        "name\tversion\tpublisher\tinstall_location\tinstall_date\t"
        "estimated_size\thive\r\n";
    std::set<std::string> seen;
    size_t count = 0;

    scan_uninstall_root(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        KEY_WOW64_64KEY, seen, output, count);
    scan_uninstall_root(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        KEY_WOW64_32KEY, seen, output, count);
    scan_uninstall_root(
        HKEY_CURRENT_USER,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        0, seen, output, count);

    write_utf8_file(join_path(software_dir, L"installed.txt"), output);
    return count;
}
