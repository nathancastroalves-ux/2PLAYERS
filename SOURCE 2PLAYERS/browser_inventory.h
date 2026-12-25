#ifndef BROWSER_INVENTORY_H
#define BROWSER_INVENTORY_H

#include <cstddef>
#include <string>

struct BrowserInventoryStats {
    size_t chromium_browsers = 0;
    size_t chromium_profiles = 0;
    size_t firefox_profiles = 0;
};

BrowserInventoryStats write_browser_inventory(
    const std::wstring& source_dir,
    const std::wstring& out_dir);

#endif
