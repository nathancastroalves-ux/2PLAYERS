#include "browser_extensions.h"
#include "file_utils.h"
#include "report_writer.h"

#include <windows.h>

#include <string>
#include <vector>

namespace {

std::string sanitize(std::string value) {
    for (char& ch : value) {
        if (ch == '\r' || ch == '\n' || ch == '\t' ||
            ch == '\0') {
            ch = ' ';
        }
    }
    return value;
}

std::string json_string(const std::string& json, const std::string& key) {
    const std::string marker = "\"" + key + "\"";
    size_t position = json.find(marker);
    if (position == std::string::npos) return {};
    position = json.find(':', position + marker.size());
    if (position == std::string::npos) return {};
    position = json.find('"', position + 1);
    if (position == std::string::npos) return {};

    std::string result;
    bool escaped = false;
    for (++position; position < json.size(); ++position) {
        const char ch = json[position];
        if (escaped) {
            result.push_back(ch);
            escaped = false;
        } else if (ch == '\\') {
            escaped = true;
        } else if (ch == '"') {
            break;
        } else {
            result.push_back(ch);
        }
    }
    return result;
}

std::string json_array(const std::string& json, const std::string& key) {
    const std::string marker = "\"" + key + "\"";
    size_t position = json.find(marker);
    if (position == std::string::npos) return {};
    position = json.find('[', position + marker.size());
    if (position == std::string::npos) return {};
    const size_t end = json.find(']', position + 1);
    if (end == std::string::npos) return {};
    std::string result = json.substr(position + 1, end - position - 1);
    size_t from = 0;
    while ((from = result.find('"', from)) != std::string::npos) {
        result.erase(from, 1);
    }
    for (char& ch : result) {
        if (ch == '\r' || ch == '\n' || ch == '\t') ch = ' ';
    }
    return result;
}

std::vector<std::wstring> child_directories(const std::wstring& root) {
    std::vector<std::wstring> result;
    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(join_path(root, L"*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return result;
    do {
        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0 ||
            !(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            continue;
        }
        result.push_back(data.cFileName);
    } while (FindNextFileW(find, &data));
    FindClose(find);
    return result;
}

void scan_chromium_extensions(const std::wstring& profile,
                              const std::string& label,
                              ReportWriter& writer,
                              BrowserExtensionStats& stats) {
    const std::wstring root = join_path(profile, L"Extensions");
    for (const std::wstring& extension_id : child_directories(root)) {
        const std::wstring extension_root = join_path(root, extension_id);
        for (const std::wstring& version :
             child_directories(extension_root)) {
            std::vector<BYTE> bytes;
            if (!read_all_bytes(
                    join_path(join_path(extension_root, version),
                              L"manifest.json"),
                    bytes)) {
                continue;
            }
            const std::string manifest(bytes.begin(), bytes.end());
            const std::string line =
                "[" + label + "] chromium\t" +
                narrow_utf8(extension_id) + "\t" +
                narrow_utf8(version) + "\t" +
                sanitize(json_string(manifest, "name")) + "\t" +
                sanitize(json_string(manifest, "description")) + "\t" +
                sanitize(json_array(manifest, "permissions")) + "\t" +
                sanitize(json_array(manifest, "host_permissions"));
            if (writer.append(line)) ++stats.chromium;
        }
    }
}

void scan_firefox_extensions(const std::wstring& profile,
                             const std::string& label,
                             ReportWriter& writer,
                             BrowserExtensionStats& stats) {
    std::vector<BYTE> bytes;
    if (!read_all_bytes(join_path(profile, L"extensions.json"), bytes)) {
        return;
    }
    const std::string json(bytes.begin(), bytes.end());
    size_t start = std::string::npos;
    int depth = 0;
    bool in_string = false;
    bool escaped = false;
    for (size_t i = 0; i < json.size(); ++i) {
        const char ch = json[i];
        if (in_string) {
            if (escaped) escaped = false;
            else if (ch == '\\') escaped = true;
            else if (ch == '"') in_string = false;
            continue;
        }
        if (ch == '"') {
            in_string = true;
        } else if (ch == '{') {
            if (depth == 0) start = i;
            ++depth;
        } else if (ch == '}' && depth > 0) {
            --depth;
            if (depth == 0 && start != std::string::npos) {
                const std::string object =
                    json.substr(start, i - start + 1);
                const std::string id = json_string(object, "id");
                if (!id.empty()) {
                    const std::string line =
                        "[" + label + "] firefox\t" + sanitize(id) +
                        "\t" + sanitize(json_string(object, "version")) +
                        "\t" + sanitize(json_string(object, "name")) +
                        "\t" + sanitize(json_string(object, "description")) +
                        "\t" + sanitize(json_string(object, "type")) +
                        "\tactive=" +
                        (object.find("\"active\":true") != std::string::npos
                             ? "1"
                             : "0");
                    if (writer.append(line)) ++stats.firefox;
                }
                start = std::string::npos;
            }
        }
    }
}

}  // namespace

BrowserExtensionStats collect_browser_extensions(
    const std::wstring& source_dir,
    const std::wstring& out_dir) {
    BrowserExtensionStats stats;
    ReportWriter writer(out_dir, L"extensions.txt");

    const std::wstring raw = join_path(
        join_path(source_dir, L"browser"), L"raw");
    for (const std::wstring& browser : child_directories(raw)) {
        for (const std::wstring& profile :
             child_directories(join_path(raw, browser))) {
            scan_chromium_extensions(
                join_path(join_path(raw, browser), profile),
                narrow_utf8(browser + L"/" + profile), writer, stats);
        }
    }

    const std::wstring apps = join_path(source_dir, L"apps");
    for (const std::wstring& app : child_directories(apps)) {
        scan_chromium_extensions(
            join_path(join_path(apps, app), L"profile"),
            narrow_utf8(app), writer, stats);
    }

    WIN32_FIND_DATAW data = {};
    HANDLE find =
        FindFirstFileW(join_path(source_dir, L"FF_*").c_str(), &data);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (!(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            scan_firefox_extensions(
                join_path(source_dir, data.cFileName),
                narrow_utf8(data.cFileName), writer, stats);
        } while (FindNextFileW(find, &data));
        FindClose(find);
    }
    return stats;
}
