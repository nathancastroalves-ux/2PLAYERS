#include "clipboard_capture.h"
#include "file_utils.h"

#include <windows.h>
#include <shellapi.h>

#include <sstream>
#include <string>
#include <vector>

namespace {

bool open_clipboard_retry() {
    for (int attempt = 0; attempt < 10; ++attempt) {
        if (OpenClipboard(nullptr)) return true;
        Sleep(50);
    }
    return false;
}

std::string clipboard_ansi(UINT format) {
    HANDLE handle = GetClipboardData(format);
    if (!handle) return {};
    const void* data = GlobalLock(handle);
    if (!data) return {};
    const SIZE_T size = GlobalSize(handle);
    std::string result(static_cast<const char*>(data), size);
    GlobalUnlock(handle);
    while (!result.empty() && result.back() == '\0') result.pop_back();
    return result;
}

}  // namespace

ClipboardStats capture_clipboard(const std::wstring& out_dir) {
    ClipboardStats stats;
    const std::wstring clipboard_dir = join_path(out_dir, L"clipboard");
    if (!ensure_directory(clipboard_dir) || !open_clipboard_retry()) {
        return stats;
    }

    if (HANDLE handle = GetClipboardData(CF_UNICODETEXT)) {
        const wchar_t* text =
            static_cast<const wchar_t*>(GlobalLock(handle));
        if (text) {
            const std::string utf8 = narrow_utf8(text);
            if (!utf8.empty()) {
                stats.text = write_utf8_file(
                    join_path(clipboard_dir, L"clipboard_text.txt"), utf8);
            }
            GlobalUnlock(handle);
        }
    }

    const UINT html_format = RegisterClipboardFormatW(L"HTML Format");
    if (html_format != 0 && IsClipboardFormatAvailable(html_format)) {
        const std::string html = clipboard_ansi(html_format);
        if (!html.empty()) {
            stats.html = write_utf8_file(
                join_path(clipboard_dir, L"clipboard.html"), html);
        }
    }

    if (IsClipboardFormatAvailable(CF_HDROP)) {
        HANDLE handle = GetClipboardData(CF_HDROP);
        HDROP drop = static_cast<HDROP>(handle);
        if (drop) {
            const UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
            std::ostringstream files;
            for (UINT i = 0; i < count; ++i) {
                const UINT length = DragQueryFileW(drop, i, nullptr, 0);
                std::vector<wchar_t> path(length + 1);
                if (DragQueryFileW(drop, i, path.data(), length + 1)) {
                    files << narrow_utf8(path.data()) << "\r\n";
                    ++stats.file_count;
                }
            }
            if (stats.file_count > 0) {
                stats.files = write_utf8_file(
                    join_path(clipboard_dir, L"clipboard_files.txt"),
                    files.str());
            }
        }
    }

    if (IsClipboardFormatAvailable(CF_DIB)) {
        HANDLE handle = GetClipboardData(CF_DIB);
        if (handle) {
            const BITMAPINFOHEADER* info =
                static_cast<const BITMAPINFOHEADER*>(GlobalLock(handle));
            const SIZE_T size = GlobalSize(handle);
            if (info && size > sizeof(BITMAPINFOHEADER)) {
                DWORD colors = info->biClrUsed;
                if (colors == 0 && info->biBitCount <= 8) {
                    colors = 1u << info->biBitCount;
                }
                BITMAPFILEHEADER file_header = {};
                file_header.bfType = 0x4D42;
                file_header.bfOffBits =
                    sizeof(BITMAPFILEHEADER) + info->biSize +
                    colors * sizeof(RGBQUAD);
                file_header.bfSize =
                    file_header.bfOffBits +
                    static_cast<DWORD>(size - info->biSize);

                const std::wstring path =
                    join_path(clipboard_dir, L"clipboard_image.bmp");
                HANDLE output = CreateFileW(
                    path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, nullptr);
                if (output != INVALID_HANDLE_VALUE) {
                    DWORD written = 0;
                    stats.image =
                        WriteFile(output, &file_header,
                                  sizeof(file_header), &written, nullptr) &&
                        written == sizeof(file_header) &&
                        WriteFile(output, info, static_cast<DWORD>(size),
                                  &written, nullptr) &&
                        written == size;
                    CloseHandle(output);
                }
                GlobalUnlock(handle);
            }
        }
    }

    CloseClipboard();
    return stats;
}
