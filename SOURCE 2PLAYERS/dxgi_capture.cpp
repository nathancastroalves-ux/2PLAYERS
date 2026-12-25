// language: C++, file: dxgi_capture.cpp
// DXGI Desktop Duplication: captura so quando ha dirty rect, JPEG com qualidade
// ajustavel, multi-monitor e fallback GDI.
//
// Defeats: nenhum (captura local). E o caminho mais rapido e menos detectavel
// que BitBlt continuo, porque usa a API oficial de duplicacao.

#include "dxgi_capture.h"
#include "screenshots.h"

#include <windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <wincodec.h>
#include <cstring>
#include <mutex>
#include <string>


namespace {

ID3D11Device* g_device = nullptr;
ID3D11DeviceContext* g_context = nullptr;
IDXGIOutputDuplication* g_dup = nullptr;
ID3D11Texture2D* g_staging = nullptr;
int g_monitor = -1;
int g_width = 0;
int g_height = 0;
bool g_force_full = true;
std::mutex g_lock;
bool g_com_ready = false;

template <typename T>
void release(T*& pointer) {
    if (pointer) {
        pointer->Release();
        pointer = nullptr;
    }
}

void release_all() {
    release(g_staging);
    release(g_dup);
    release(g_context);
    release(g_device);
    g_monitor = -1;
    g_width = g_height = 0;
    g_force_full = true;
}

struct monitor_info {
    IDXGIAdapter1* adapter = nullptr;
    IDXGIOutput* output = nullptr;
    RECT desktop{};
    int width = 0;
    int height = 0;
};

std::vector<monitor_info> enumerate_outputs(bool keep_references) {
    std::vector<monitor_info> result;
    IDXGIFactory1* factory = nullptr;
    if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&factory)))) return result;

    IDXGIAdapter1* adapter = nullptr;
    for (UINT a = 0; factory->EnumAdapters1(a, &adapter) != DXGI_ERROR_NOT_FOUND; ++a) {
        IDXGIOutput* output = nullptr;
        for (UINT o = 0; adapter->EnumOutputs(o, &output) != DXGI_ERROR_NOT_FOUND; ++o) {
            DXGI_OUTPUT_DESC desc{};
            if (SUCCEEDED(output->GetDesc(&desc))) {
                monitor_info info;
                info.desktop = desc.DesktopCoordinates;
                info.width = desc.DesktopCoordinates.right - desc.DesktopCoordinates.left;
                info.height = desc.DesktopCoordinates.bottom - desc.DesktopCoordinates.top;
                result.push_back(info);
                if (keep_references) {
                    result.back().adapter = adapter;
                    result.back().output = output;
                    continue;
                }
            }
            output->Release();
        }
        if (!keep_references) adapter->Release();
    }
    factory->Release();
    return result;
}

bool create_duplication(int monitor_index) {
    release_all();

    std::vector<monitor_info> outputs = enumerate_outputs(true);
    if (outputs.empty()) return false;

    monitor_info chosen = outputs[monitor_index >= 0 &&
                                  static_cast<size_t>(monitor_index) < outputs.size()
                                      ? monitor_index
                                      : 0];

    D3D_FEATURE_LEVEL level = D3D_FEATURE_LEVEL_11_0;
    const HRESULT created = D3D11CreateDevice(
        chosen.adapter, D3D_DRIVER_TYPE_UNKNOWN, nullptr, 0, nullptr, 0,
        D3D11_SDK_VERSION, &g_device, &level, &g_context);
    if (FAILED(created)) {
        for (auto& entry : outputs) {
            release(entry.adapter);
            release(entry.output);
        }
        return false;
    }

    IDXGIOutput1* output1 = nullptr;
    if (FAILED(chosen.output->QueryInterface(IID_PPV_ARGS(&output1))) || !output1) {
        for (auto& entry : outputs) {
            release(entry.adapter);
            release(entry.output);
        }
        release_all();
        return false;
    }

    const HRESULT duplicated = output1->DuplicateOutput(g_device, &g_dup);
    output1->Release();
    for (auto& entry : outputs) {
        release(entry.adapter);
        release(entry.output);
    }
    if (FAILED(duplicated) || !g_dup) {
        release_all();
        return false;
    }

    g_monitor = monitor_index;
    g_width = chosen.width;
    g_height = chosen.height;

    D3D11_TEXTURE2D_DESC desc{};
    desc.Width = static_cast<UINT>(g_width);
    desc.Height = static_cast<UINT>(g_height);
    desc.MipLevels = 1;
    desc.ArraySize = 1;
    desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    desc.SampleDesc.Count = 1;
    desc.Usage = D3D11_USAGE_STAGING;
    desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    if (FAILED(g_device->CreateTexture2D(&desc, nullptr, &g_staging))) {
        release_all();
        return false;
    }
    return true;
}

bool encode_jpeg(const std::vector<unsigned char>& bgra, int width, int height,
                 int quality, std::vector<unsigned char>& out) {
    IWICImagingFactory* wic = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                                IID_PPV_ARGS(&wic))) || !wic) {
        return false;
    }

    IWICBitmap* bitmap = nullptr;
    const UINT stride = static_cast<UINT>(width) * 4;
    const HRESULT from_memory = wic->CreateBitmapFromMemory(
        static_cast<UINT>(width), static_cast<UINT>(height),
        GUID_WICPixelFormat32bppBGRA, stride,
        static_cast<UINT>(bgra.size()),
        const_cast<BYTE*>(bgra.data()), &bitmap);
    if (FAILED(from_memory)) {
        wic->Release();
        return false;
    }

    IStream* stream = nullptr;
    bool ok = false;
    do {
        if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream))) break;

        IWICBitmapEncoder* encoder = nullptr;
        if (FAILED(wic->CreateEncoder(GUID_ContainerFormatJpeg, nullptr, &encoder))) break;

        IWICBitmapFrameEncode* frame = nullptr;
        IPropertyBag2* options = nullptr;
        if (FAILED(encoder->Initialize(stream, WICBitmapEncoderNoCache))) break;
        if (FAILED(encoder->CreateNewFrame(&frame, &options))) break;

        if (options) {
            PROPBAG2 name{};
            name.pstrName = const_cast<LPOLESTR>(L"ImageQuality");
            VARIANT value{};
            VariantInit(&value);
            value.vt = VT_R4;
            value.fltVal = static_cast<float>(quality) / 100.0f;
            options->Write(1, &name, &value);
        }
        if (FAILED(frame->Initialize(options))) break;

        WICPixelFormatGUID format = GUID_WICPixelFormat24bppBGR;
        if (FAILED(frame->SetSize(static_cast<UINT>(width), static_cast<UINT>(height)))) break;
        if (FAILED(frame->SetPixelFormat(&format))) break;
        if (FAILED(frame->WriteSource(bitmap, nullptr))) break;
        if (FAILED(frame->Commit())) break;
        if (FAILED(encoder->Commit())) break;

        HGLOBAL global = nullptr;
        if (FAILED(GetHGlobalFromStream(stream, &global)) || !global) break;

        STATSTG stat{};
        if (FAILED(stream->Stat(&stat, STATFLAG_NONAME))) break;
        const SIZE_T size = static_cast<SIZE_T>(stat.cbSize.QuadPart);
        const void* data = GlobalLock(global);
        if (!data || !size) {
            GlobalUnlock(global);
            break;
        }
        out.assign(static_cast<const unsigned char*>(data),
                   static_cast<const unsigned char*>(data) + size);
        GlobalUnlock(global);
        ok = true;

        release(frame);
        release(options);
        release(encoder);
    } while (false);

    release(stream);
    release(bitmap);
    release(wic);
    return ok && !out.empty();
}

bool gdi_fallback(std::vector<unsigned char>& out) {
    // reaproveita o capturador GDI/WIC ja existente do projeto
    return capture_virtual_screen_png(out);
}

}  // namespace

std::vector<std::string> dxgi_monitors() {
    std::vector<std::string> result;
    for (const auto& entry : enumerate_outputs(false)) {
        std::string line = std::to_string(result.size()) + "|" +
                           std::to_string(entry.width) + "x" +
                           std::to_string(entry.height);
        result.push_back(line);
    }
    return result;
}

void dxgi_reset() { g_force_full = true; }

bool dxgi_capture(int monitor, int quality, capture_format format,
                  std::vector<unsigned char>& out, bool& changed) {
    out.clear();
    changed = false;

    std::lock_guard<std::mutex> guard(g_lock);

    if (!g_com_ready) {
        const HRESULT com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        g_com_ready = SUCCEEDED(com) || com == RPC_E_CHANGED_MODE;
    }

    if (!g_dup || g_monitor != monitor) {
        if (!create_duplication(monitor)) {
            return gdi_fallback(out);
        }
        g_force_full = true;
    }

    DXGI_OUTDUPL_FRAME_INFO info{};
    IDXGIResource* resource = nullptr;
    HRESULT acquired = g_dup->AcquireNextFrame(60, &info, &resource);
    if (acquired == DXGI_ERROR_WAIT_TIMEOUT) {
        return false;  // nada mudou: nao gasta banda
    }
    if (FAILED(acquired)) {
        // perdeu o desktop (troca de resolucao, sessao bloqueada): recria
        release_all();
        return false;
    }

    ID3D11Texture2D* texture = nullptr;
    const bool got_texture =
        resource && SUCCEEDED(resource->QueryInterface(IID_PPV_ARGS(&texture)));
    release(resource);

    if (!got_texture || !texture) {
        g_dup->ReleaseFrame();
        return false;
    }

    // Sem dirty rect e sem acumulo de move rect: quadro identico ao anterior.
    const bool dirty = info.AccumulatedFrames > 0 ||
                       info.TotalMetadataBufferSize > 0 ||
                       info.LastPresentTime.QuadPart != 0;
    if (!dirty && !g_force_full) {
        release(texture);
        g_dup->ReleaseFrame();
        return false;
    }

    g_context->CopyResource(g_staging, texture);
    release(texture);

    D3D11_MAPPED_SUBRESOURCE mapped{};
    if (FAILED(g_context->Map(g_staging, 0, D3D11_MAP_READ, 0, &mapped))) {
        g_dup->ReleaseFrame();
        return false;
    }

    std::vector<unsigned char> bgra(static_cast<size_t>(g_width) * g_height * 4);
    for (int y = 0; y < g_height; ++y) {
        memcpy(bgra.data() + static_cast<size_t>(y) * g_width * 4,
               static_cast<unsigned char*>(mapped.pData) +
                   static_cast<size_t>(y) * mapped.RowPitch,
               static_cast<size_t>(g_width) * 4);
    }
    g_context->Unmap(g_staging, 0);
    g_dup->ReleaseFrame();

    if (format == capture_format::jpeg) {
        if (!encode_jpeg(bgra, g_width, g_height, quality, out)) {
            return gdi_fallback(out);
        }
    } else {
        return gdi_fallback(out);
    }

    g_force_full = false;
    changed = true;
    return true;
}
