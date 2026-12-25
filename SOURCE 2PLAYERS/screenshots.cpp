#include "screenshots.h"
#include "file_utils.h"

#include <windows.h>
#include <wincodec.h>

#include <cstring>
#include <iterator>
#include <mutex>
#include <sstream>
#include <string>

namespace {

void enable_dpi_awareness() {
    using SetDpiAwarenessContextFn = BOOL(WINAPI*)(HANDLE);
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    const auto set_context =
        reinterpret_cast<SetDpiAwarenessContextFn>(
            user32 ? GetProcAddress(user32,
                                    "SetProcessDpiAwarenessContext")
                   : nullptr);
    if (set_context && set_context(reinterpret_cast<HANDLE>(-4))) return;
    SetProcessDPIAware();
}

std::string clean(std::string value) {
    for (char& ch : value) {
        if (ch == '\r' || ch == '\n' || ch == '\t') ch = ' ';
    }
    return value;
}

bool save_png(IWICImagingFactory* factory, HBITMAP bitmap,
              const std::wstring& path) {
    IWICBitmap* source = nullptr;
    IWICStream* stream = nullptr;
    IWICBitmapEncoder* encoder = nullptr;
    IWICBitmapFrameEncode* frame = nullptr;
    bool success = false;

    if (SUCCEEDED(factory->CreateBitmapFromHBITMAP(
            bitmap, nullptr, WICBitmapIgnoreAlpha, &source)) &&
        SUCCEEDED(factory->CreateStream(&stream)) &&
        SUCCEEDED(stream->InitializeFromFilename(path.c_str(),
                                                 GENERIC_WRITE)) &&
        SUCCEEDED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr,
                                         &encoder)) &&
        SUCCEEDED(encoder->Initialize(
            stream, WICBitmapEncoderNoCache)) &&
        SUCCEEDED(encoder->CreateNewFrame(&frame, nullptr)) &&
        SUCCEEDED(frame->Initialize(nullptr)) &&
        SUCCEEDED(frame->WriteSource(source, nullptr)) &&
        SUCCEEDED(frame->Commit()) &&
        SUCCEEDED(encoder->Commit())) {
        success = true;
    }

    if (frame) frame->Release();
    if (encoder) encoder->Release();
    if (stream) stream->Release();
    if (source) source->Release();
    return success;
}

bool save_png_memory(IWICImagingFactory* factory, HBITMAP bitmap,
                     std::vector<unsigned char>& png) {
    IWICBitmap* source = nullptr;
    IStream* stream = nullptr;
    IWICBitmapEncoder* encoder = nullptr;
    IWICBitmapFrameEncode* frame = nullptr;
    bool success = false;
    png.clear();

    if (SUCCEEDED(factory->CreateBitmapFromHBITMAP(
            bitmap, nullptr, WICBitmapIgnoreAlpha, &source)) &&
        SUCCEEDED(CreateStreamOnHGlobal(nullptr, TRUE, &stream)) &&
        SUCCEEDED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr,
                                         &encoder)) &&
        SUCCEEDED(encoder->Initialize(
            stream, WICBitmapEncoderNoCache)) &&
        SUCCEEDED(encoder->CreateNewFrame(&frame, nullptr)) &&
        SUCCEEDED(frame->Initialize(nullptr)) &&
        SUCCEEDED(frame->WriteSource(source, nullptr)) &&
        SUCCEEDED(frame->Commit()) &&
        SUCCEEDED(encoder->Commit())) {
        STATSTG statistics = {};
        HGLOBAL global = nullptr;
        if (SUCCEEDED(stream->Stat(&statistics, STATFLAG_NONAME)) &&
            statistics.cbSize.QuadPart > 0 &&
            SUCCEEDED(GetHGlobalFromStream(stream, &global)) && global) {
            const void* data = GlobalLock(global);
            if (data) {
                png.resize(
                    static_cast<size_t>(statistics.cbSize.QuadPart));
                memcpy(png.data(), data, png.size());
                GlobalUnlock(global);
                success = true;
            }
        }
    }

    if (frame) frame->Release();
    if (encoder) encoder->Release();
    if (stream) stream->Release();
    if (source) source->Release();
    return success;
}

bool capture_region(IWICImagingFactory* factory, int x, int y, int width,
                    int height, const std::wstring& path) {
    if (!factory || width <= 0 || height <= 0) return false;

    HDC screen = GetDC(nullptr);
    HDC memory = CreateCompatibleDC(screen);
    HBITMAP bitmap = CreateCompatibleBitmap(screen, width, height);
    HGDIOBJ previous = SelectObject(memory, bitmap);
    const bool copied =
        BitBlt(memory, 0, 0, width, height, screen, x, y, SRCCOPY | CAPTUREBLT);

    bool saved = false;
    if (copied) saved = save_png(factory, bitmap, path);

    SelectObject(memory, previous);
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);
    return saved;
}

bool capture_window(IWICImagingFactory* factory, HWND window,
                    const std::wstring& path) {
    if (!window || IsIconic(window)) return false;
    RECT bounds = {};
    if (!GetWindowRect(window, &bounds)) return false;
    const int width = bounds.right - bounds.left;
    const int height = bounds.bottom - bounds.top;
    if (width <= 0 || height <= 0) return false;

    HDC screen = GetDC(nullptr);
    HDC memory = CreateCompatibleDC(screen);
    HBITMAP bitmap = CreateCompatibleBitmap(screen, width, height);
    HGDIOBJ previous = SelectObject(memory, bitmap);
    BOOL copied = PrintWindow(window, memory, 2);
    if (!copied) {
        HDC window_dc = GetWindowDC(window);
        copied = BitBlt(memory, 0, 0, width, height, window_dc, 0, 0,
                        SRCCOPY | CAPTUREBLT);
        if (window_dc) ReleaseDC(window, window_dc);
    }

    bool saved = false;
    if (copied) saved = save_png(factory, bitmap, path);

    SelectObject(memory, previous);
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);
    return saved;
}

struct MonitorContext {
    IWICImagingFactory* factory = nullptr;
    const std::wstring* output_dir = nullptr;
    ScreenshotStats* stats = nullptr;
};

BOOL CALLBACK monitor_callback(HMONITOR monitor, HDC, LPRECT,
                               LPARAM parameter) {
    MonitorContext* context =
        reinterpret_cast<MonitorContext*>(parameter);
    MONITORINFO info = {};
    info.cbSize = sizeof(info);
    if (!GetMonitorInfoW(monitor, &info)) return TRUE;

    const std::wstring path = join_path(
        *context->output_dir,
        L"monitor_" + std::to_wstring(context->stats->monitors + 1) +
            L".png");
    capture_region(context->factory, info.rcMonitor.left,
                   info.rcMonitor.top,
                   info.rcMonitor.right - info.rcMonitor.left,
                   info.rcMonitor.bottom - info.rcMonitor.top, path);
    ++context->stats->monitors;
    return TRUE;
}

std::string foreground_process(HWND window) {
    DWORD process_id = 0;
    GetWindowThreadProcessId(window, &process_id);
    if (process_id == 0) return {};
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                 process_id);
    if (!process) return {};

    wchar_t path[32768] = {};
    DWORD size = std::size(path);
    const bool queried =
        QueryFullProcessImageNameW(process, 0, path, &size);
    CloseHandle(process);
    if (!queried) return {};

    const std::wstring full(path, size);
    const size_t separator = full.find_last_of(L"\\/");
    return narrow_utf8(separator == std::wstring::npos
                           ? full
                           : full.substr(separator + 1));
}

}  // namespace

ScreenshotStats capture_screenshots(const std::wstring& out_dir) {
    ScreenshotStats stats;
    const std::wstring screen_dir = join_path(out_dir, L"screen");
    if (!ensure_directory(screen_dir)) return stats;

    enable_dpi_awareness();
    const HRESULT initialized =
        CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool should_uninitialize = SUCCEEDED(initialized);

    IWICImagingFactory* factory = nullptr;
    if (SUCCEEDED(CoCreateInstance(
            CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
            IID_IWICImagingFactory,
            reinterpret_cast<void**>(&factory))) &&
        factory) {
        stats.desktop = capture_region(
            factory, GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
            join_path(screen_dir, L"desktop.png"));

        MonitorContext context = {factory, &screen_dir, &stats};
        EnumDisplayMonitors(nullptr, nullptr, monitor_callback,
                            reinterpret_cast<LPARAM>(&context));

        HWND foreground_window = GetForegroundWindow();
        stats.foreground = capture_window(
            factory, foreground_window,
            join_path(screen_dir, L"foreground.png"));

        std::ostringstream info;
        SYSTEMTIME local = {};
        GetLocalTime(&local);
        info << "local_time=" << local.wYear << "-" << local.wMonth << "-"
             << local.wDay << " " << local.wHour << ":" << local.wMinute
             << ":" << local.wSecond << "\r\n";
        info << "virtual_screen=" << GetSystemMetrics(SM_CXVIRTUALSCREEN)
             << "x" << GetSystemMetrics(SM_CYVIRTUALSCREEN) << "\r\n";
        info << "monitors=" << stats.monitors << "\r\n";

        const std::string process_name =
            clean(foreground_process(foreground_window));
        if (!process_name.empty()) {
            info << "foreground_process=" << process_name << "\r\n";
        }
        wchar_t title[1024] = {};
        if (foreground_window &&
            GetWindowTextW(foreground_window, title,
                           std::size(title)) > 0) {
            info << "foreground_title="
                 << clean(narrow_utf8(title)) << "\r\n";
        }
        write_utf8_file(join_path(screen_dir, L"capture_info.txt"),
                        info.str());
        factory->Release();
    }

    if (should_uninitialize) CoUninitialize();
    return stats;
}

bool capture_virtual_screen_png(std::vector<unsigned char>& png) {
    static std::mutex capture_mutex;
    std::lock_guard<std::mutex> lock(capture_mutex);
    enable_dpi_awareness();

    const int x = GetSystemMetrics(SM_XVIRTUALSCREEN);
    const int y = GetSystemMetrics(SM_YVIRTUALSCREEN);
    const int width = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    const int height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (width <= 0 || height <= 0) return false;

    HDC screen = GetDC(nullptr);
    HDC memory = CreateCompatibleDC(screen);
    HBITMAP bitmap = CreateCompatibleBitmap(screen, width, height);
    HGDIOBJ previous = SelectObject(memory, bitmap);
    const bool copied =
        BitBlt(memory, 0, 0, width, height, screen, x, y,
               SRCCOPY | CAPTUREBLT);

    bool result = false;
    if (copied) {
        const HRESULT initialized =
            CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        IWICImagingFactory* factory = nullptr;
        if (SUCCEEDED(CoCreateInstance(
                CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                IID_IWICImagingFactory,
                reinterpret_cast<void**>(&factory))) &&
            factory) {
            result = save_png_memory(factory, bitmap, png);
            factory->Release();
        }
        if (SUCCEEDED(initialized)) CoUninitialize();
    }

    SelectObject(memory, previous);
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);
    return result;
}
