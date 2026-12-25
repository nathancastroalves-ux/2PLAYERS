#ifndef SCREENSHOTS_H
#define SCREENSHOTS_H

#include <cstddef>
#include <string>
#include <vector>

struct ScreenshotStats {
    bool desktop = false;
    bool foreground = false;
    size_t monitors = 0;
};

ScreenshotStats capture_screenshots(const std::wstring& out_dir);
bool capture_virtual_screen_png(std::vector<unsigned char>& png);

#endif
