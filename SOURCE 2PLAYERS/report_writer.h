#ifndef REPORT_WRITER_H
#define REPORT_WRITER_H

#include <set>
#include <string>

class ReportWriter {
public:
    ReportWriter(const std::wstring& out_dir, const std::wstring& file_name);

    bool append(const std::string& line);
    size_t appended() const { return appended_; }

private:
    std::wstring path_;
    std::set<std::string> lines_;
    size_t appended_ = 0;
};

#endif
