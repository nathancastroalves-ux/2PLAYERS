// language: C++, file: test_stack_spoof.cpp
// Valida o call-stack spoofer e os wrappers de API.
// Build: g++ -std=c++20 -O2 -fno-omit-frame-pointer -fno-exceptions ^
//        test_stack_spoof.cpp stack_spoof.cpp stack_spoof_asm.S -o test_stack_spoof.exe
#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstdint>

#include "stack_spoof.h"

static void* g_frames[24];
static USHORT g_frames_n = 0;

extern "C" __attribute__((noinline)) uint64_t capture_target(uint64_t value) {
    g_frames_n = RtlCaptureStackBackTrace(0, 24, g_frames, nullptr);
    return value + 1;
}

extern "C" __attribute__((noinline)) uint64_t spoof_invoker(uint64_t value,
                                                             uintptr_t* call_site) {
    uintptr_t args[1] = {value};
    const uintptr_t result = stack_spoof::call(
        reinterpret_cast<uintptr_t>(&capture_target), args, 1);
after_call:
    if (call_site) *call_site = reinterpret_cast<uintptr_t>(&&after_call);
    return result;
}

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    int falhas = 0;
    const bool pronto = stack_spoof::ready();
    std::printf("%s spoofer pronto\n", pronto ? "ok  " : "FAIL");
    if (!pronto) ++falhas;

    uintptr_t call_site = 0;
    const uint64_t r = spoof_invoker(41, &call_site);
    if (r != 42) {
        std::printf("FAIL retorno do alvo: %llu\n", static_cast<unsigned long long>(r));
        ++falhas;
    } else {
        std::printf("ok   retorno do alvo = 42\n");
    }
    bool caller_visivel = false;
    for (USHORT i = 0; i < g_frames_n; ++i) {
        if (reinterpret_cast<uintptr_t>(g_frames[i]) == call_site) caller_visivel = true;
    }
    std::printf("%s chamador original oculto (%u frames, call_site=%p)\n",
                caller_visivel ? "FAIL" : "ok  ", g_frames_n,
                reinterpret_cast<void*>(call_site));
    if (caller_visivel) ++falhas;

    HANDLE proc = stack_spoof::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                           GetCurrentProcessId());
    if (!proc) {
        std::printf("FAIL OpenProcess wrapper (%lu)\n", GetLastError());
        ++falhas;
    } else {
        std::printf("ok   OpenProcess wrapper\n");
        CloseHandle(proc);
    }

    HANDLE snap = stack_spoof::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        std::printf("FAIL CreateToolhelp32Snapshot wrapper (%lu)\n", GetLastError());
        ++falhas;
    } else {
        std::printf("ok   CreateToolhelp32Snapshot wrapper\n");
        CloseHandle(snap);
    }

    wchar_t exe[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    HANDLE file = stack_spoof::CreateFileW(exe, GENERIC_READ, FILE_SHARE_READ, nullptr,
                                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                                           nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        std::printf("FAIL CreateFileW wrapper (%lu)\n", GetLastError());
        ++falhas;
    } else {
        std::printf("ok   CreateFileW wrapper (7 args)\n");
        CloseHandle(file);
    }

    std::printf("%d falha(s)\n", falhas);
    return falhas ? 1 : 0;
}
