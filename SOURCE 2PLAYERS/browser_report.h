#ifndef BROWSER_REPORT_H
#define BROWSER_REPORT_H

#include <cstddef>
#include <string>

struct BrowserReportStats {
    size_t passwords = 0;
    size_t cookies = 0;
    size_t cards = 0;
    size_t tokens = 0;
};

BrowserReportStats extract_browser_reports(const std::wstring& source_dir,
                                           const std::wstring& out_dir);
bool has_browser_report_inputs(const std::wstring& source_dir);

#endif
