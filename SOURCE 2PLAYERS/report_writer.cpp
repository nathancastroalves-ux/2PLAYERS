#include "report_writer.h"
#include "file_utils.h"

#include <vector>

ReportWriter::ReportWriter(const std::wstring& out_dir,
                           const std::wstring& file_name)
    : path_(join_path(join_path(out_dir, L"browser"), file_name)) {
    const std::wstring parent =
        path_.substr(0, path_.find_last_of(L"\\/"));
    if (!parent.empty()) ensure_directory(parent);

    std::vector<BYTE> bytes;
    if (!read_all_bytes(path_, bytes)) return;

    std::string current;
    for (BYTE byte : bytes) {
        if (byte == '\r' || byte == '\n') {
            if (!current.empty()) {
                lines_.insert(current);
                current.clear();
            }
        } else {
            current.push_back(static_cast<char>(byte));
        }
    }
    if (!current.empty()) lines_.insert(current);
}

bool ReportWriter::append(const std::string& line) {
    if (line.empty() || !lines_.insert(line).second) return false;
    if (!append_utf8_file(path_, line + "\r\n")) {
        lines_.erase(line);
        return false;
    }
    ++appended_;
    return true;
}
