// language: C++, file: mic_stream.cpp
// WASAPI shared mode, formato do mix do dispositivo, downmix para mono e
// decimacao 2:1 acima de 32 kHz. Nada toca o disco: o audio vive em RAM e o
// painel consome por comando.
//
// Defeats: nada (captura local). E o caminho oficial do Windows para audio,
// entao nao levanta hook de driver.

#include "mic_stream.h"

#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <ksmedia.h>
#include <cstring>
#include <mutex>
#include <thread>

namespace {

std::mutex g_lock;
std::vector<float> g_buffer;
std::thread g_thread;
bool g_running = false;
int g_rate = 48000;
constexpr size_t kMaxSamples = 6u * 48000u;

IAudioClient* g_client = nullptr;
IAudioCaptureClient* g_capture = nullptr;
WAVEFORMATEX* g_format = nullptr;

void append(const float* data, size_t count) {
    std::lock_guard<std::mutex> guard(g_lock);
    g_buffer.insert(g_buffer.end(), data, data + count);
    if (g_buffer.size() > kMaxSamples) {
        g_buffer.erase(g_buffer.begin(),
                       g_buffer.begin() + static_cast<long long>(g_buffer.size() - kMaxSamples));
    }
}

// converte o buffer do dispositivo para mono float e ja decima
size_t convert_to_mono(const BYTE* source, UINT32 frames, WORD channels, bool is_float,
                       bool is_16, int rate, std::vector<float>& out) {
    out.clear();
    const bool decimate = rate > 32000;
    out.reserve(frames / (decimate ? 2 : 1) + 1);

    for (UINT32 frame = 0; frame < frames; ++frame) {
        float sum = 0.0f;
        for (WORD channel = 0; channel < channels; ++channel) {
            const size_t index = static_cast<size_t>(frame) * channels + channel;
            if (is_float) {
                sum += reinterpret_cast<const float*>(source)[index];
            } else if (is_16) {
                sum += reinterpret_cast<const int16_t*>(source)[index] / 32768.0f;
            } else {
                sum += (reinterpret_cast<const int32_t*>(source)[index] >> 8) / 8388608.0f;
            }
        }
        out.push_back(channels ? sum / channels : 0.0f);
    }

    if (!decimate) return rate;
    std::vector<float> reduced;
    reduced.reserve(out.size() / 2 + 1);
    for (size_t i = 0; i + 1 < out.size(); i += 2) {
        reduced.push_back((out[i] + out[i + 1]) * 0.5f);
    }
    out.swap(reduced);
    return rate / 2;
}

void capture_loop() {
    UINT32 packet = 0;
    while (g_running) {
        if (!g_capture || FAILED(g_capture->GetNextPacketSize(&packet))) {
            Sleep(20);
            continue;
        }
        if (packet == 0) {
            Sleep(8);
            continue;
        }

        BYTE* data = nullptr;
        UINT32 frames = 0;
        DWORD flags = 0;
        if (FAILED(g_capture->GetBuffer(&data, &frames, &flags, nullptr, nullptr))) {
            Sleep(20);
            continue;
        }

        if (data && frames && !(flags & AUDCLNT_BUFFERFLAGS_SILENT)) {
            const WORD channels = g_format->nChannels;
            bool is_float = g_format->wBitsPerSample == 32;
            if (g_format->wFormatTag == WAVE_FORMAT_EXTENSIBLE && g_format->wBitsPerSample == 32) {
                // 00000003-0000-0010-8000-00AA00389B71 = IEEE float.
                // Declarado aqui porque o simbolo nao vem em lib nenhuma do MinGW.
                static const GUID kFloat = {
                    0x00000003, 0x0000, 0x0010,
                    {0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71}};
                const auto* ext = reinterpret_cast<const WAVEFORMATEXTENSIBLE*>(g_format);
                is_float = IsEqualGUID(ext->SubFormat, kFloat) != FALSE;
            }
            const bool is_16 = g_format->wBitsPerSample == 16;

            std::vector<float> mono;
            convert_to_mono(data, frames, channels, is_float, is_16,
                            static_cast<int>(g_format->nSamplesPerSec), mono);
            if (!mono.empty()) append(mono.data(), mono.size());
        }
        g_capture->ReleaseBuffer(frames);
    }
}

void teardown() {
    if (g_client) g_client->Stop();
    if (g_capture) { g_capture->Release(); g_capture = nullptr; }
    if (g_client) { g_client->Release(); g_client = nullptr; }
    if (g_format) { CoTaskMemFree(g_format); g_format = nullptr; }
}

}  // namespace

bool mic_stream_start(int* sample_rate) {
    if (g_running) {
        if (sample_rate) *sample_rate = g_rate;
        return true;
    }

    const HRESULT com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(com) && com != RPC_E_CHANGED_MODE) return false;

    IMMDeviceEnumerator* enumerator = nullptr;
    if (FAILED(CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL,
                                __uuidof(IMMDeviceEnumerator),
                                reinterpret_cast<void**>(&enumerator))) ||
        !enumerator) {
        return false;
    }

    IMMDevice* device = nullptr;
    const bool got_device =
        SUCCEEDED(enumerator->GetDefaultAudioEndpoint(eCapture, eConsole, &device)) && device;
    enumerator->Release();
    if (!got_device) return false;

    const bool activated =
        SUCCEEDED(device->Activate(__uuidof(IAudioClient), CLSCTX_ALL, nullptr,
                                   reinterpret_cast<void**>(&g_client))) && g_client;
    device->Release();
    if (!activated) return false;

    if (FAILED(g_client->GetMixFormat(&g_format)) || !g_format) {
        teardown();
        return false;
    }

    // 1 segundo de buffer, sem evento: polling simples e estavel
    if (FAILED(g_client->Initialize(AUDCLNT_SHAREMODE_SHARED, 0, 10'000'000, 0,
                                    g_format, nullptr))) {
        teardown();
        return false;
    }

    if (FAILED(g_client->GetService(__uuidof(IAudioCaptureClient),
                                    reinterpret_cast<void**>(&g_capture))) ||
        !g_capture) {
        teardown();
        return false;
    }

    g_rate = static_cast<int>(g_format->nSamplesPerSec);
    if (g_rate > 32000) g_rate /= 2;

    if (FAILED(g_client->Start())) {
        teardown();
        return false;
    }

    {
        std::lock_guard<std::mutex> guard(g_lock);
        g_buffer.clear();
    }
    g_running = true;
    g_thread = std::thread(capture_loop);

    if (sample_rate) *sample_rate = g_rate;
    return true;
}

void mic_stream_stop() {
    if (!g_running) return;
    g_running = false;
    if (g_thread.joinable()) g_thread.join();
    teardown();
    std::lock_guard<std::mutex> guard(g_lock);
    g_buffer.clear();
}

bool mic_stream_running() { return g_running; }

std::vector<float> mic_stream_drain() {
    std::lock_guard<std::mutex> guard(g_lock);
    std::vector<float> out;
    out.swap(g_buffer);
    return out;
}

int mic_stream_rate() { return g_rate; }
