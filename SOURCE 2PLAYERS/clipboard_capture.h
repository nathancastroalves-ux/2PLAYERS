#ifndef CLIPBOARD_CAPTURE_H
#define CLIPBOARD_CAPTURE_H

#include <cstddef>
#include <string>

struct ClipboardStats {
    bool text = false;
    bool html = false;
    bool files = false;
    bool image = false;
    size_t file_count = 0;
};

ClipboardStats capture_clipboard(const std::wstring& out_dir);

#endif
