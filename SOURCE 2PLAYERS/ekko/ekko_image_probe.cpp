// language: C++, file: ekko_image_probe.cpp, target: Windows x64, MinGW g++ 16
// Ekko na IMAGEM REAL de um modulo carregado (alvo.dll), nao numa regiao
// solta: a thread principal fica no kernel (WaitForSingleObject), o stub roda
// fora do modulo, cifra a imagem inteira, aplica PAGE_READONLY, mede, dorme no
// timer, decifra e restaura. Depois o wake prova execucao chamando o export.
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "ekko_image_stub_blob.h"

namespace {

struct EkkoImageParams {
    unsigned char* region;
    unsigned long long len;
    unsigned char key;
    void* (*vprotect)(void*, unsigned long long, unsigned long, unsigned long*);
    unsigned long (*wait_for)(void*, unsigned long);
    int (*set_event)(void*);
    void (*sleep_fn)(unsigned long);
    void* ev_ready;
    void* ev_masked;
    void* ev_done;
    void* timer;
    unsigned long ms;
    unsigned long protect_before;
    unsigned long protect_during;
    volatile unsigned long long mz;
    volatile unsigned long long pe;
    volatile unsigned long long strings;
    unsigned long long mz_after;
    unsigned long long pe_after;
    unsigned long long strings_after;
    const unsigned char* needles[8];
    unsigned long needle_lens[8];
    unsigned long n_needles;
};

unsigned long long scan_mz(const unsigned char* p, unsigned long long n) {
    return (n >= 2 && p[0] == 0x4D && p[1] == 0x5A) ? 1 : 0;
}

unsigned long long scan_pe(const unsigned char* p, unsigned long long n) {
    if (n < 0x40) return 0;
    unsigned long off = 0;
    for (int i = 0; i < 4; ++i) off |= static_cast<unsigned long>(p[0x3C + i]) << (8 * i);
    if (static_cast<unsigned long long>(off) + 4 > n) return 0;
    return (p[off] == 'P' && p[off + 1] == 'E' && p[off + 2] == 0 && p[off + 3] == 0)
               ? 1 : 0;
}

unsigned long long scan_strings(const unsigned char* p, unsigned long long n,
                                const std::vector<std::string>& needles) {
    unsigned long long total = 0;
    for (const std::string& needle : needles) {
        for (unsigned long long i = 0; i + needle.size() <= n; ++i) {
            if (memcmp(p + i, needle.data(), needle.size()) == 0) ++total;
        }
    }
    return total;
}

static void marca(const char* texto) {
    HANDLE f = CreateFileW(L"C:\\Users\\Public\\2p_img_stage.txt", FILE_APPEND_DATA,
                           FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD w = 0; WriteFile(f, texto, (DWORD)strlen(texto), &w, nullptr);
    WriteFile(f, "\n", 1, &w, nullptr); CloseHandle(f);
}
std::wstring dir_do_exe() {
    wchar_t path[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring s(path);
    return s.substr(0, s.find_last_of(L'\\') + 1);
}

}  // namespace

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    int ms = argc > 1 ? atoi(argv[1]) : 1200;
    if (ms < 400) ms = 400;

    const std::wstring dll_path = dir_do_exe() + L"alvo.dll";
    marca("A_antes_load");
    HMODULE alvo = LoadLibraryW(dll_path.c_str());
    if (!alvo) {
        std::printf("{\"ok\":false,\"erro\":\"alvo.dll\"}\n");
        return 1;
    }
    auto* base = reinterpret_cast<unsigned char*>(alvo);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const unsigned long long len = nt->OptionalHeader.SizeOfImage;

    const std::vector<std::string> needles = {
        "EKKO_IMAGE_MARKER_1", "2PLAYERS_EKKO_IMAGE", "WinUpdateHealth",
        "EKKO_SLEEP_STR", "2P_IMAGE_BACKER"};
    const unsigned long long mz_antes = scan_mz(base, len);
    const unsigned long long pe_antes = scan_pe(base, len);
    const unsigned long long str_antes = scan_strings(base, len, needles);
    MEMORY_BASIC_INFORMATION mbi_antes{};
    VirtualQuery(base, &mbi_antes, sizeof(mbi_antes));
    struct Pagina { void* addr; size_t tam; DWORD prot; };
    std::vector<Pagina> paginas;
    for (unsigned char* a = base; a < base + len;) {
        MEMORY_BASIC_INFORMATION mi{};
        if (!VirtualQuery(a, &mi, sizeof(mi))) break;
        paginas.push_back({a, mi.RegionSize, mi.Protect});
        a += mi.RegionSize;
    }
    const std::vector<unsigned char> original(base, base + len);

    void* stub = VirtualAlloc(nullptr, kEkkoImageStubSize, MEM_COMMIT | MEM_RESERVE,
                              PAGE_EXECUTE_READWRITE);
    if (!stub) {
        std::printf("{\"ok\":false,\"erro\":\"stub\"}\n");
        return 2;
    }
    memcpy(stub, kEkkoImageStub, kEkkoImageStubSize);
    DWORD velho = 0;
    VirtualProtect(stub, kEkkoImageStubSize, PAGE_EXECUTE_READ, &velho);

    HANDLE pronto = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE mascarado = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE fim = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE timer = CreateWaitableTimerW(nullptr, TRUE, nullptr);
    LARGE_INTEGER due{};
    due.QuadPart = -static_cast<LONGLONG>(ms) * 10000;
    SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE);

    EkkoImageParams p{};
    p.region = base;
    p.len = len;
    p.key = static_cast<unsigned char>((GetTickCount64() % 200) + 11);
    p.vprotect = reinterpret_cast<decltype(p.vprotect)>(VirtualProtect);
    p.wait_for = reinterpret_cast<decltype(p.wait_for)>(WaitForSingleObject);
    p.set_event = reinterpret_cast<decltype(p.set_event)>(SetEvent);
    p.sleep_fn = reinterpret_cast<decltype(p.sleep_fn)>(Sleep);
    p.ev_ready = pronto;
    p.ev_masked = mascarado;
    p.ev_done = fim;
    p.timer = timer;
    p.ms = static_cast<unsigned long>(ms);
    p.n_needles = static_cast<unsigned long>(needles.size());
    for (size_t i = 0; i < needles.size(); ++i) {
        p.needles[i] = reinterpret_cast<const unsigned char*>(needles[i].data());
        p.needle_lens[i] = static_cast<unsigned long>(needles[i].size());
    }

    const ULONGLONG inicio = GetTickCount64();
    HANDLE thread = CreateThread(nullptr, 0,
                                 reinterpret_cast<LPTHREAD_START_ROUTINE>(stub),
                                 &p, 0, nullptr);
    if (!thread) {
        std::printf("{\"ok\":false,\"erro\":\"thread\"}\n");
        return 3;
    }
    marca("B_thread");
    SetEvent(pronto);
    const bool acordou = WaitForSingleObject(fim, static_cast<DWORD>(ms) + 15000) ==
                         WAIT_OBJECT_0;
    marca("C_acordou");
    const ULONGLONG total = GetTickCount64() - inicio;
    for (const Pagina& pg : paginas) {
        DWORD velho_pg = 0;
        VirtualProtect(pg.addr, pg.tam, pg.prot, &velho_pg);
    }
    const bool intacto = memcmp(base, original.data(), static_cast<size_t>(len)) == 0;
    MEMORY_BASIC_INFORMATION mbi_depois{};
    VirtualQuery(base, &mbi_depois, sizeof(mbi_depois));
    const unsigned long long mz_depois = scan_mz(base, len);
    const unsigned long long pe_depois = scan_pe(base, len);
    const unsigned long long str_depois = scan_strings(base, len, needles);

    unsigned long magic = 0;
    if (intacto) {
        auto fn = reinterpret_cast<unsigned long (*)()>(
            GetProcAddress(alvo, "magic"));
        if (fn) magic = fn();
    }

    std::printf(
        "{\"ok\":true,\"ms\":%llu,\"imagem\":%llu,\"antes\":{\"mz\":%llu,\"pe\":%llu,"
        "\"strings\":%llu,\"prot\":\"0x%lx\"},\"durante\":{\"mz\":%llu,\"pe\":%llu,"
        "\"strings\":%llu,\"prot\":\"0x%lx\"},\"depois\":{\"mz\":%llu,\"pe\":%llu,"
        "\"strings\":%llu,\"prot\":\"0x%lx\",\"intacto\":%s,\"magic\":\"0x%lx\","
        "\"total_ms\":%llu},\"acordou\":%s}\n",
        static_cast<unsigned long long>(ms), len, mz_antes, pe_antes, str_antes,
        mbi_antes.Protect, p.mz, p.pe, p.strings, p.protect_during, mz_depois,
        pe_depois, str_depois, mbi_depois.Protect, intacto ? "true" : "false",
        magic, total, acordou ? "true" : "false");

    WaitForSingleObject(thread, 2000);
    CloseHandle(thread);
    CloseHandle(timer);
    CloseHandle(pronto);
    CloseHandle(mascarado);
    CloseHandle(fim);
    VirtualFree(stub, 0, MEM_RELEASE);
    return 0;
}
