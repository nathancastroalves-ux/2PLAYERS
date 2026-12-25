#ifndef BROWSER_EXTENSIONS_H
#define BROWSER_EXTENSIONS_H

#include <cstddef>
#include <string>

struct BrowserExtensionStats {
    size_t chromium = 0;
    size_t firefox = 0;
};

BrowserExtensionStats collect_browser_extensions(
    const std::wstring& source_dir,
    const std::wstring& out_dir);

#endif
