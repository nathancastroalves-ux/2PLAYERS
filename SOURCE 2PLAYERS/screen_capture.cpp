// language: C++, file: screen_capture.cpp, target: Windows 10/11, MinGW g++ -std=c++20
//
// Por que este arquivo existe:
//   o caminho antigo (dxgi_capture.cpp) assumia que o desktop era sempre
//   BGRA8. Em maquina com HDR ligado o Windows entrega R16G16B16A16_FLOAT,
//   o CopyResource para a staging BGRA falhava e sobrava tela preta.
//   E quando o DXGI nao abria, o fallback gerava PNG de tela cheia: 5 MB por
//   quadro, ~200 ms de CPU, 2 fps no painel.
//
// O que este motor faz:
//   1. le o formato real do desktop (DXGI_OUTDUPL_DESC.ModeDesc.Format) e cria
//      a staging com esse mesmo formato;
//   2. converte na CPU: BGRA8, RGBA8, 10-bit e FP16 (HDR) com curva sRGB;
//   3. reduz a escala na conversao (a banda cai sem custo de GPU);
//   4. desenha o cursor (a duplicacao nao entrega o ponteiro no bitmap);
//   5. hash do quadro: sem mudanca = sem JPEG, sem envio;
//   6. GDI como reserva, tambem em JPEG e tambem escalado.

#include "screen_capture.h"

#include <windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <wincodec.h>

#include <cmath>
#include <cstring>
#include <mutex>
#include <vector>

namespace {

// ---------------------------------------------------------------- estado

struct dxgi_session {
    ID3D11Device* device = nullptr;
    ID3D11DeviceContext* context = nullptr;
    IDXGIOutputDuplication* dup = nullptr;
    ID3D11Texture2D* staging = nullptr;
    DXGI_FORMAT format = DXGI_FORMAT_B8G8R8A8_UNORM;
    int width = 0;
    int height = 0;
    bool valid = false;
};

dxgi_session g_dxgi;
int g_monitor = 0;
int g_scale = 100;
bool g_com_ready = false;
std::uint64_t g_last_hash = 0;
bool g_have_hash = false;
ULONGLONG g_retry_dxgi_at = 0;
int g_fail_streak = 0;

std::mutex g_lock;
std::vector<unsigned char> g_row;   // linha de origem convertida

// DIB section reaproveitada: e nela que o cursor e desenhado pelo GDI
HBITMAP g_dib = nullptr;
void* g_dib_bits = nullptr;
HDC g_dib_dc = nullptr;
int g_dib_width = 0;
int g_dib_height = 0;

IWICImagingFactory* g_wic = nullptr;
bool g_wic_tried = false;

template <typename T>
void release(T*& pointer) {
    if (pointer) {
        pointer->Release();
        pointer = nullptr;
    }
}

void release_dxgi() {
    release(g_dxgi.staging);
    release(g_dxgi.dup);
    release(g_dxgi.context);
    release(g_dxgi.device);
    g_dxgi.valid = false;
    g_dxgi.width = 0;
    g_dxgi.height = 0;
}

void release_dib() {
    if (g_dib_dc) {
        DeleteDC(g_dib_dc);
        g_dib_dc = nullptr;
    }
    if (g_dib) {
        DeleteObject(g_dib);
        g_dib = nullptr;
    }
    g_dib_bits = nullptr;
    g_dib_width = 0;
    g_dib_height = 0;
}

void ensure_com() {
    if (g_com_ready) return;
    const HRESULT com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    g_com_ready = SUCCEEDED(com) || com == RPC_E_CHANGED_MODE;
}

// ---------------------------------------------------------------- formato

// tabela linear -> sRGB, montada uma vez no carregamento
struct srgb_lut {
    unsigned char value[4096];
    srgb_lut() {
        for (int i = 0; i < 4096; ++i) {
            const double linear = static_cast<double>(i) / 4095.0;
            const double encoded = linear <= 0.0031308
                                       ? linear * 12.92
                                       : 1.055 * std::pow(linear, 1.0 / 2.4) - 0.055;
            int level = static_cast<int>(encoded * 255.0 + 0.5);
            if (level < 0) level = 0;
            if (level > 255) level = 255;
            value[i] = static_cast<unsigned char>(level);
        }
    }
};

const srgb_lut g_srgb;

inline float half_to_float(std::uint16_t half) {
    const std::uint32_t sign = static_cast<std::uint32_t>(half & 0x8000u) << 16;
    std::uint32_t exponent = (half >> 10) & 0x1fu;
    std::uint32_t mantissa = half & 0x3ffu;
    std::uint32_t bits;

    if (exponent == 0) {
        if (mantissa == 0) {
            bits = sign;
        } else {
            exponent = 127 - 15 + 1;
            while ((mantissa & 0x400u) == 0) {
                mantissa <<= 1;
                --exponent;
            }
            mantissa &= 0x3ffu;
            bits = sign | (exponent << 23) | (mantissa << 13);
        }
    } else if (exponent == 31) {
        bits = sign | 0x7f800000u | (mantissa << 13);
    } else {
        bits = sign | ((exponent + 112) << 23) | (mantissa << 13);
    }

    float value;
    std::memcpy(&value, &bits, sizeof(value));
    return value;
}

inline unsigned char srgb_from_float(float linear) {
    if (!(linear > 0.0f)) return 0;   // cobre NaN e negativo
    if (linear >= 1.0f) return 255;
    return g_srgb.value[static_cast<int>(linear * 4095.0f)];
}

// converte uma linha de origem (formato do desktop) para BGRA8
void convert_row(const unsigned char* source, int width, DXGI_FORMAT format,
                 unsigned char* target) {
    switch (format) {
        case DXGI_FORMAT_B8G8R8A8_UNORM:
        case DXGI_FORMAT_B8G8R8A8_UNORM_SRGB:
        case DXGI_FORMAT_B8G8R8X8_UNORM: {
            std::memcpy(target, source, static_cast<size_t>(width) * 4);
            break;
        }
        case DXGI_FORMAT_R8G8B8A8_UNORM:
        case DXGI_FORMAT_R8G8B8A8_UNORM_SRGB: {
            for (int x = 0; x < width; ++x) {
                target[x * 4 + 0] = source[x * 4 + 2];
                target[x * 4 + 1] = source[x * 4 + 1];
                target[x * 4 + 2] = source[x * 4 + 0];
                target[x * 4 + 3] = 255;
            }
            break;
        }
        case DXGI_FORMAT_R10G10B10A2_UNORM: {
            const std::uint32_t* pixel =
                reinterpret_cast<const std::uint32_t*>(source);
            for (int x = 0; x < width; ++x) {
                const std::uint32_t value = pixel[x];
                target[x * 4 + 0] = static_cast<unsigned char>((value & 0x3ffu) >> 2);
                target[x * 4 + 1] = static_cast<unsigned char>(((value >> 10) & 0x3ffu) >> 2);
                target[x * 4 + 2] = static_cast<unsigned char>(((value >> 20) & 0x3ffu) >> 2);
                target[x * 4 + 3] = 255;
            }
            break;
        }
        case DXGI_FORMAT_R16G16B16A16_FLOAT: {
            const std::uint16_t* pixel =
                reinterpret_cast<const std::uint16_t*>(source);
            for (int x = 0; x < width; ++x) {
                target[x * 4 + 0] = srgb_from_float(half_to_float(pixel[x * 4 + 2]));
                target[x * 4 + 1] = srgb_from_float(half_to_float(pixel[x * 4 + 1]));
                target[x * 4 + 2] = srgb_from_float(half_to_float(pixel[x * 4 + 0]));
                target[x * 4 + 3] = 255;
            }
            break;
        }
        default: {
            // formato exotico: copia cru; se ficar errado o painel mostra,
            // e o proximo build trata o formato novo
            std::memcpy(target, source, static_cast<size_t>(width) * 4);
            break;
        }
    }
}

void scale_line(const unsigned char* source, int source_width, int target_width,
                unsigned char* target) {
    if (source_width == target_width) {
        std::memcpy(target, source, static_cast<size_t>(target_width) * 4);
        return;
    }
    const int step = source_width / target_width;
    if (step >= 2) {
        for (int x = 0; x < target_width; ++x) {
            const int begin = x * step;
            int b = 0, g = 0, r = 0;
            for (int i = 0; i < step; ++i) {
                const int index = (begin + i) * 4;
                b += source[index + 0];
                g += source[index + 1];
                r += source[index + 2];
            }
            target[x * 4 + 0] = static_cast<unsigned char>(b / step);
            target[x * 4 + 1] = static_cast<unsigned char>(g / step);
            target[x * 4 + 2] = static_cast<unsigned char>(r / step);
            target[x * 4 + 3] = 255;
        }
        return;
    }
    for (int x = 0; x < target_width; ++x) {
        const int sx = x * source_width / target_width;
        std::memcpy(target + x * 4, source + sx * 4, 4);
    }
}

void build_row(const unsigned char* source, int source_width,
               DXGI_FORMAT format, int target_width, unsigned char* target) {
    convert_row(source, source_width, format, g_row.data());
    scale_line(g_row.data(), source_width, target_width, target);
}

std::uint64_t hash_pixels(const unsigned char* data, size_t bytes) {
    std::uint64_t hash = 1469598103934665603ull;
    const size_t count = bytes / 8;
    for (size_t i = 0; i < count; ++i) {
        std::uint64_t word = 0;
        std::memcpy(&word, data + i * 8, sizeof(word));
        hash ^= word;
        hash *= 1099511628211ull;
    }
    return hash;
}

// amostra rapida: tudo preto? (sessao bloqueada devolve preto no GDI)
bool looks_black(const unsigned char* data, size_t bytes) {
    const size_t step = bytes > 8192 ? bytes / 4096 : 4;
    for (size_t i = 0; i + 4 <= bytes; i += step) {
        if (data[i + 0] || data[i + 1] || data[i + 2]) return false;
    }
    return true;
}

// ---------------------------------------------------------------- cursor

bool ensure_dib(int width, int height) {
    if (g_dib && g_dib_width == width && g_dib_height == height) return true;
    release_dib();

    BITMAPINFO info = {};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = width;
    info.bmiHeader.biHeight = -height;   // top-down
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;

    HDC screen = GetDC(nullptr);
    HDC memory = screen ? CreateCompatibleDC(screen) : nullptr;
    void* bits = nullptr;
    HBITMAP bitmap = memory
                         ? CreateDIBSection(memory, &info, DIB_RGB_COLORS, &bits,
                                            nullptr, 0)
                         : nullptr;
    if (screen) ReleaseDC(nullptr, screen);
    if (!bitmap || !bits || !memory) {
        if (memory) DeleteDC(memory);
        if (bitmap) DeleteObject(bitmap);
        return false;
    }
    SelectObject(memory, bitmap);
    g_dib = bitmap;
    g_dib_bits = bits;
    g_dib_dc = memory;
    g_dib_width = width;
    g_dib_height = height;
    return true;
}

void draw_cursor(int x, int y, int width, int height) {
    if (!g_dib_dc) return;
    if (x < -64 || y < -64 || x > width + 64 || y > height + 64) return;

    CURSORINFO cursor = {};
    cursor.cbSize = sizeof(cursor);
    if (!GetCursorInfo(&cursor)) return;
    if (!(cursor.flags & CURSOR_SHOWING) || !cursor.hCursor) return;

    // DrawIconEx faz a composicao alfa direto na DIB section, que e o mesmo
    // buffer que vai para o JPEG
    DrawIconEx(g_dib_dc, x, y, cursor.hCursor, 0, 0, 0, nullptr, DI_NORMAL);
}

// ---------------------------------------------------------------- DXGI

bool pick_monitor(int index, IDXGIAdapter1*& adapter_out,
                  IDXGIOutput*& output_out, int& width, int& height) {
    adapter_out = nullptr;
    output_out = nullptr;
    width = 0;
    height = 0;

    IDXGIFactory1* factory = nullptr;
    if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&factory))) || !factory) return false;

    int seen = 0;
    bool found = false;
    IDXGIAdapter1* adapter = nullptr;
    for (UINT a = 0;
         !found && factory->EnumAdapters1(a, &adapter) != DXGI_ERROR_NOT_FOUND;
         ++a) {
        IDXGIOutput* output = nullptr;
        for (UINT o = 0; adapter->EnumOutputs(o, &output) != DXGI_ERROR_NOT_FOUND;
             ++o) {
            DXGI_OUTPUT_DESC desc = {};
            const bool described = SUCCEEDED(output->GetDesc(&desc));
            if (described && seen == index) {
                adapter_out = adapter;
                output_out = output;
                width = desc.DesktopCoordinates.right - desc.DesktopCoordinates.left;
                height = desc.DesktopCoordinates.bottom - desc.DesktopCoordinates.top;
                found = true;
                break;
            }
            output->Release();
            if (described) ++seen;
        }
        if (!found) adapter->Release();
    }
    factory->Release();
    return found && width > 0 && height > 0;
}

bool create_session() {
    release_dxgi();

    IDXGIAdapter1* adapter = nullptr;
    IDXGIOutput* output = nullptr;
    int desktop_width = 0;
    int desktop_height = 0;
    if (!pick_monitor(g_monitor, adapter, output, desktop_width, desktop_height)) {
        return false;
    }

    const D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_1,
                                        D3D_FEATURE_LEVEL_11_0,
                                        D3D_FEATURE_LEVEL_10_1,
                                        D3D_FEATURE_LEVEL_10_0};
    const UINT level_count = static_cast<UINT>(sizeof(levels) / sizeof(levels[0]));
    D3D_FEATURE_LEVEL level = D3D_FEATURE_LEVEL_11_0;

    HRESULT created = D3D11CreateDevice(
        adapter, D3D_DRIVER_TYPE_UNKNOWN, nullptr,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT, levels, level_count,
        D3D11_SDK_VERSION, &g_dxgi.device, &level, &g_dxgi.context);

    if (FAILED(created)) {
        // GPU hibrida / driver antigo: tenta o adaptador padrao do sistema
        created = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr,
                                    D3D11_CREATE_DEVICE_BGRA_SUPPORT, levels,
                                    level_count, D3D11_SDK_VERSION,
                                    &g_dxgi.device, &level, &g_dxgi.context);
    }

    if (FAILED(created) || !g_dxgi.device) {
        release_dxgi();
        release(adapter);
        release(output);
        return false;
    }

    IDXGIOutput1* output1 = nullptr;
    const bool has_output1 =
        SUCCEEDED(output->QueryInterface(IID_PPV_ARGS(&output1))) && output1;
    release(output);
    release(adapter);
    if (!has_output1) {
        release_dxgi();
        return false;
    }

    const HRESULT duplicated = output1->DuplicateOutput(g_dxgi.device, &g_dxgi.dup);
    output1->Release();
    if (FAILED(duplicated) || !g_dxgi.dup) {
        release_dxgi();
        return false;
    }

    DXGI_OUTDUPL_DESC desc = {};
    g_dxgi.dup->GetDesc(&desc);
    g_dxgi.format = desc.ModeDesc.Format;
    g_dxgi.width = static_cast<int>(desc.ModeDesc.Width);
    g_dxgi.height = static_cast<int>(desc.ModeDesc.Height);
    if (g_dxgi.width <= 0 || g_dxgi.height <= 0) {
        g_dxgi.width = desktop_width;
        g_dxgi.height = desktop_height;
    }

    D3D11_TEXTURE2D_DESC staging = {};
    staging.Width = static_cast<UINT>(g_dxgi.width);
    staging.Height = static_cast<UINT>(g_dxgi.height);
    staging.MipLevels = 1;
    staging.ArraySize = 1;
    staging.Format = g_dxgi.format;
    staging.SampleDesc.Count = 1;
    staging.Usage = D3D11_USAGE_STAGING;
    staging.CPUAccessFlags = D3D11_CPU_ACCESS_READ;

    if (FAILED(g_dxgi.device->CreateTexture2D(&staging, nullptr, &g_dxgi.staging)) ||
        !g_dxgi.staging) {
        release_dxgi();
        return false;
    }

    g_dxgi.valid = true;
    g_have_hash = false;   // o proximo quadro sempre conta como mudanca
    return true;
}

int scaled(int source, int percent) {
    int value = source * percent / 100;
    if (value < 16) value = 16;
    if (value > source) value = source;
    return value;
}

// ---------------------------------------------------------------- GDI

// BitBlt + StretchBlt direto para a DIB do tamanho final.
bool capture_gdi(int target_width, int target_height, bool& black) {
    black = false;
    const int left = GetSystemMetrics(SM_XVIRTUALSCREEN);
    const int top = GetSystemMetrics(SM_YVIRTUALSCREEN);
    const int width = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    const int height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (width <= 0 || height <= 0) return false;
    if (!ensure_dib(target_width, target_height)) return false;

    HDC screen = GetDC(nullptr);
    if (!screen) return false;
    SetStretchBltMode(g_dib_dc, HALFTONE);   // devolve o modo anterior: nao testar
    SetBrushOrgEx(g_dib_dc, 0, 0, nullptr);
    const bool copied =
        StretchBlt(g_dib_dc, 0, 0, target_width, target_height, screen, left, top,
                   width, height, SRCCOPY | CAPTUREBLT) != FALSE;
    ReleaseDC(nullptr, screen);
    if (!copied) return false;

    POINT pointer = {};
    if (GetCursorPos(&pointer)) {
        draw_cursor((pointer.x - left) * target_width / width,
                    (pointer.y - top) * target_height / height, target_width,
                    target_height);
    }

    black = looks_black(static_cast<const unsigned char*>(g_dib_bits),
                        static_cast<size_t>(target_width) * target_height * 4);
    return true;
}

}  // namespace

namespace screen_capture {

void configure(int monitor, int scale_percent) {
    std::lock_guard<std::mutex> guard(g_lock);
    if (monitor < 0) monitor = 0;
    if (scale_percent < 10) scale_percent = 10;
    if (scale_percent > 100) scale_percent = 100;
    if (g_monitor != monitor) {
        g_monitor = monitor;
        release_dxgi();
    }
    g_scale = scale_percent;
}

const char* state_name(state_code code) {
    switch (code) {
        case state_code::ok: return "ok";
        case state_code::no_change: return "ok";
        case state_code::access_lost: return "locked";
        case state_code::secure_desktop: return "secure";
        case state_code::no_output: return "off";
    }
    return "ok";
}

bool monitor_size(int& width, int& height) {
    width = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    return width > 0 && height > 0;
}

state_code grab(raw_frame& out) {
    std::lock_guard<std::mutex> guard(g_lock);
    ensure_com();

    out.changed = false;
    out.from_gdi = false;
    out.hdr = false;

    const ULONGLONG now = GetTickCount64();
    const bool dxgi_open = g_dxgi.valid || now >= g_retry_dxgi_at;

    int source_width = 0;
    int source_height = 0;
    if (dxgi_open) {
        if (!g_dxgi.valid && !create_session()) {
            g_retry_dxgi_at = now + 3000;
            ++g_fail_streak;
        }
    }

    if (g_dxgi.valid) {
        DXGI_OUTDUPL_FRAME_INFO info = {};
        IDXGIResource* resource = nullptr;
        const HRESULT acquired = g_dxgi.dup->AcquireNextFrame(16, &info, &resource);

        if (acquired == DXGI_ERROR_WAIT_TIMEOUT) {
            release(resource);
            return state_code::no_change;
        }
        if (FAILED(acquired)) {
            release(resource);
            release_dxgi();
            g_retry_dxgi_at = now + 1500;
            ++g_fail_streak;
        } else {
            ID3D11Texture2D* texture = nullptr;
            bool usable = resource &&
                          SUCCEEDED(resource->QueryInterface(IID_PPV_ARGS(&texture))) &&
                          texture;
            release(resource);

            if (usable) {
                D3D11_TEXTURE2D_DESC source_desc = {};
                texture->GetDesc(&source_desc);
                const bool same_shape =
                    static_cast<int>(source_desc.Width) == g_dxgi.width &&
                    static_cast<int>(source_desc.Height) == g_dxgi.height &&
                    source_desc.Format == g_dxgi.format;
                if (!same_shape) {
                    // troca de resolucao ou de formato: refaz a sessao
                    release(texture);
                    g_dxgi.dup->ReleaseFrame();
                    release_dxgi();
                    g_retry_dxgi_at = now + 500;
                    return state_code::no_change;
                }

                g_dxgi.context->CopyResource(g_dxgi.staging, texture);
                release(texture);

                D3D11_MAPPED_SUBRESOURCE mapped = {};
                if (FAILED(g_dxgi.context->Map(g_dxgi.staging, 0, D3D11_MAP_READ, 0,
                                               &mapped))) {
                    g_dxgi.dup->ReleaseFrame();
                    release_dxgi();
                    g_retry_dxgi_at = now + 1500;
                    ++g_fail_streak;
                    return state_code::no_change;
                }

                source_width = g_dxgi.width;
                source_height = g_dxgi.height;
                const int width = scaled(source_width, g_scale);
                const int height = scaled(source_height, g_scale);
                const size_t stride = static_cast<size_t>(width) * 4;

                if (!ensure_dib(width, height)) {
                    g_dxgi.context->Unmap(g_dxgi.staging, 0);
                    g_dxgi.dup->ReleaseFrame();
                    return state_code::no_change;
                }

                g_row.resize(static_cast<size_t>(source_width) * 4);
                unsigned char* destination = static_cast<unsigned char*>(g_dib_bits);

                for (int y = 0; y < height; ++y) {
                    const int source_y = y * source_height / height;
                    const unsigned char* line =
                        static_cast<const unsigned char*>(mapped.pData) +
                        static_cast<size_t>(source_y) * mapped.RowPitch;
                    build_row(line, source_width, g_dxgi.format, width,
                              destination + static_cast<size_t>(y) * stride);
                }

                g_dxgi.context->Unmap(g_dxgi.staging, 0);

                if (info.PointerPosition.Visible) {
                    const LONG position_x = info.PointerPosition.Position.x;
                    const LONG position_y = info.PointerPosition.Position.y;
                    // ponteiro em outro monitor: nao desenha nada aqui
                    if (position_x >= 0 && position_y >= 0) {
                        draw_cursor(static_cast<int>(position_x * g_scale / 100),
                                    static_cast<int>(position_y * g_scale / 100),
                                    width, height);
                    }
                }

                g_dxgi.dup->ReleaseFrame();
                g_fail_streak = 0;
                g_retry_dxgi_at = 0;

                const size_t bytes = stride * static_cast<size_t>(height);
                out.hash = hash_pixels(destination, bytes);
                out.width = width;
                out.height = height;
                out.source_width = source_width;
                out.source_height = source_height;
                out.hdr = g_dxgi.format == DXGI_FORMAT_R16G16B16A16_FLOAT;
                out.changed = !g_have_hash || out.hash != g_last_hash;
                g_have_hash = true;
                g_last_hash = out.hash;

                // identico ao anterior: nao copia 8 MB so para jogar fora
                if (!out.changed) return state_code::no_change;

                out.bgra.resize(bytes);
                std::memcpy(out.bgra.data(), destination, bytes);
                return state_code::ok;
            }

            if (g_dxgi.dup) g_dxgi.dup->ReleaseFrame();
        }
    }

    // ---- reserva: GDI. Tambem descobre sessao bloqueada (imagem toda preta)
    const int source_w = source_width > 0 ? source_width
                                          : GetSystemMetrics(SM_CXVIRTUALSCREEN);
    const int source_h = source_height > 0 ? source_height
                                           : GetSystemMetrics(SM_CYVIRTUALSCREEN);
    const int width = scaled(source_w, g_scale);
    const int height = scaled(source_h, g_scale);
    bool black = false;
    if (!capture_gdi(width, height, black)) {
        return g_fail_streak > 8 ? state_code::access_lost : state_code::no_change;
    }
    if (black && g_fail_streak > 4) {
        // DXGI fora + GDI preto: tela protegida (UAC/BIOS) ou jogo exclusivo
        return state_code::secure_desktop;
    }

    const size_t bytes = static_cast<size_t>(width) * height * 4;
    const unsigned char* data = static_cast<const unsigned char*>(g_dib_bits);
    out.hash = hash_pixels(data, bytes);
    out.width = width;
    out.height = height;
    out.source_width = source_w;
    out.source_height = source_h;
    out.from_gdi = true;
    out.changed = !g_have_hash || out.hash != g_last_hash;
    g_have_hash = true;
    g_last_hash = out.hash;

    out.bgra.resize(bytes);
    std::memcpy(out.bgra.data(), data, bytes);
    return state_code::ok;
}

bool encode_jpeg(const raw_frame& frame, int quality,
                 std::vector<unsigned char>& jpeg) {
    jpeg.clear();
    if (frame.bgra.empty() || frame.width <= 0 || frame.height <= 0) return false;

    // a fabrica WIC e criada uma vez. No codigo antigo era um CoCreateInstance
    // por quadro, o que sozinho custava ~10 ms por frame.
    if (!g_wic && !g_wic_tried) {
        g_wic_tried = true;
        ensure_com();
        CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                         IID_PPV_ARGS(&g_wic));
    }
    if (!g_wic) return false;

    if (quality < 10) quality = 10;
    if (quality > 95) quality = 95;

    IWICBitmap* bitmap = nullptr;
    const UINT stride = static_cast<UINT>(frame.width) * 4;
    if (FAILED(g_wic->CreateBitmapFromMemory(
            static_cast<UINT>(frame.width), static_cast<UINT>(frame.height),
            GUID_WICPixelFormat32bppBGRA, stride,
            static_cast<UINT>(frame.bgra.size()),
            const_cast<BYTE*>(frame.bgra.data()), &bitmap)) ||
        !bitmap) {
        return false;
    }

    IStream* stream = nullptr;
    IWICBitmapEncoder* encoder = nullptr;
    IWICBitmapFrameEncode* encoder_frame = nullptr;
    IPropertyBag2* options = nullptr;
    bool ok = false;

    do {
        if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream)) || !stream) break;
        if (FAILED(g_wic->CreateEncoder(GUID_ContainerFormatJpeg, nullptr, &encoder)) ||
            !encoder) {
            break;
        }
        if (FAILED(encoder->Initialize(stream, WICBitmapEncoderNoCache))) break;
        if (FAILED(encoder->CreateNewFrame(&encoder_frame, &options))) break;

        if (options) {
            PROPBAG2 name = {};
            name.pstrName = const_cast<LPOLESTR>(L"ImageQuality");
            VARIANT value;
            VariantInit(&value);
            value.vt = VT_R4;
            value.fltVal = static_cast<float>(quality) / 100.0f;
            options->Write(1, &name, &value);
        }
        if (FAILED(encoder_frame->Initialize(options))) break;

        WICPixelFormatGUID format = GUID_WICPixelFormat24bppBGR;
        if (FAILED(encoder_frame->SetSize(static_cast<UINT>(frame.width),
                                          static_cast<UINT>(frame.height)))) {
            break;
        }
        if (FAILED(encoder_frame->SetPixelFormat(&format))) break;
        if (FAILED(encoder_frame->WriteSource(bitmap, nullptr))) break;
        if (FAILED(encoder_frame->Commit())) break;
        if (FAILED(encoder->Commit())) break;

        HGLOBAL global = nullptr;
        if (FAILED(GetHGlobalFromStream(stream, &global)) || !global) break;
        STATSTG stat = {};
        if (FAILED(stream->Stat(&stat, STATFLAG_NONAME))) break;
        const SIZE_T size = static_cast<SIZE_T>(stat.cbSize.QuadPart);
        if (!size) break;
        const void* data = GlobalLock(global);
        if (!data) break;
        jpeg.assign(static_cast<const unsigned char*>(data),
                    static_cast<const unsigned char*>(data) + size);
        GlobalUnlock(global);
        ok = true;
    } while (false);

    release(encoder_frame);
    release(options);
    release(encoder);
    release(stream);
    release(bitmap);
    return ok && !jpeg.empty();
}

void shutdown() {
    std::lock_guard<std::mutex> guard(g_lock);
    release_dxgi();
    release_dib();
    release(g_wic);
    g_wic_tried = false;
    g_row.clear();
    g_row.shrink_to_fit();
    g_have_hash = false;
    g_fail_streak = 0;
    g_retry_dxgi_at = 0;
}

}  // namespace screen_capture
