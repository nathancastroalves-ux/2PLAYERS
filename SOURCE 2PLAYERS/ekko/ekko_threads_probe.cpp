// language: C++, file: ekko_threads_probe.cpp, target: Windows x64, MinGW g++ 16
// Ekko na imagem REAL do processo (o proprio EXE) com as outras threads
// suspensas: a thread principal fica no kernel, duas workers sao suspensas, o
// stub externo cifra a imagem inteira, mede, dorme e restaura. Ao voltar, as
// workers sao retomadas e os contadores provam que seguiram vivas.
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

static void marca(const char* t) { HANDLE f=CreateFileW(L"C:\\Users\\Public\\2p_thr.txt",FILE_APPEND_DATA,FILE_SHARE_READ,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr); if(f==INVALID_HANDLE_VALUE) return; DWORD w=0; WriteFile(f,t,(DWORD)strlen(t),&w,nullptr); WriteFile(f,"\n",1,&w,nullptr); CloseHandle(f); }
volatile LONG g_ticks = 0;
volatile LONG g_vivas = 0;

const char* g_marcadores[] = {"EKKO_THREADS_MARKER_A", "EKKO_THREADS_MARKER_B",
                              "2PLAYERS_THREADS_IMAGE"};

DWORD WINAPI worker(LPVOID) {
    InterlockedIncrement(&g_vivas);
    for (;;) {
        InterlockedIncrement(&g_ticks);
        Sleep(20);
    }
}

unsigned long long scan_mz(const unsigned char* p, unsigned long long n) {
    return (n >= 2 && p[0] == 0x4D && p[1] == 0x5A) ? 1 : 0;
}
unsigned long long scan_pe(const unsigned char* p, unsigned long long n) {
    if (n < 0x40) return 0;
    unsigned long off = 0;
    for (int i = 0; i < 4; ++i) off |= static_cast<unsigned long>(p[0x3C + i]) << (8 * i);
    if (static_cast<unsigned long long>(off) + 4 > n) return 0;
    return (p[off] == 'P' && p[off + 1] == 'E' && p[off + 2] == 0 && p[off + 3] == 0) ? 1 : 0;
}
unsigned long long scan_strings(const unsigned char* p, unsigned long long n,
                                const std::vector<std::string>& needles) {
    unsigned long long total = 0;
    for (const std::string& s : needles)
        for (unsigned long long i = 0; i + s.size() <= n; ++i)
            if (memcmp(p + i, s.data(), s.size()) == 0) ++total;
    return total;
}

}  // namespace

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    int ms = argc > 1 ? atoi(argv[1]) : 1200;
    if (ms < 400) ms = 400;

    HMODULE self = GetModuleHandleW(nullptr);
    auto* base = reinterpret_cast<unsigned char*>(self);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const unsigned long long len = nt->OptionalHeader.SizeOfImage;

    std::vector<std::string> needles;
    for (const char* m : g_marcadores) needles.push_back(m);
    // impedir que o linker descarte os marcadores
    if (g_marcadores[0][0] == '\0') return 9;

    const unsigned long long mz_antes = scan_mz(base, len);
    const unsigned long long pe_antes = scan_pe(base, len);
    const unsigned long long str_antes = scan_strings(base, len, needles);
    std::vector<unsigned char> original(base, base + len);

    struct Pagina { void* addr; size_t tam; DWORD prot; };
    std::vector<Pagina> paginas;
    for (unsigned char* a = base; a < base + len;) {
        MEMORY_BASIC_INFORMATION mi{};
        if (!VirtualQuery(a, &mi, sizeof(mi))) break;
        paginas.push_back({a, mi.RegionSize, mi.Protect});
        a += mi.RegionSize;
    }

    HANDLE pronto = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE mascarado = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE fim = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE timer = CreateWaitableTimerW(nullptr, TRUE, nullptr);
    LARGE_INTEGER due{};
    due.QuadPart = -static_cast<LONGLONG>(ms) * 10000;
    SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE);

    // workers: duas threads rodando codigo da imagem
    HANDLE workers[2] = {CreateThread(nullptr, 0, worker, nullptr, 0, nullptr),
                         CreateThread(nullptr, 0, worker, nullptr, 0, nullptr)};
    Sleep(150);
    marca("A_workers");
    const LONG ticks_antes = g_ticks;
    // suspende as outras threads antes de cifrar a imagem
    for (HANDLE t : workers) SuspendThread(t);
    marca("B_suspensas");
    const LONG ticks_suspensas = g_ticks;

    void* stub = VirtualAlloc(nullptr, kEkkoImageStubSize, MEM_COMMIT | MEM_RESERVE,
                              PAGE_EXECUTE_READWRITE);
    memcpy(stub, kEkkoImageStub, kEkkoImageStubSize);
    DWORD velho = 0;
    VirtualProtect(stub, kEkkoImageStubSize, PAGE_EXECUTE_READ, &velho);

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

    // deixa todas as paginas executaveis e graváveis antes da janela (o stub
    // passa para RO e devolve RWX; o main restaura as protecoes originais)
    for (const Pagina& pg : paginas) {
        DWORD antigo = 0;
        VirtualProtect(pg.addr, pg.tam, PAGE_EXECUTE_READWRITE, &antigo);
    }
    const ULONGLONG inicio = GetTickCount64();
    HANDLE thread = CreateThread(nullptr, 0,
                                 reinterpret_cast<LPTHREAD_START_ROUTINE>(stub), &p, 0,
                                 nullptr);
    marca("C_thread");
    SetEvent(pronto);
    const bool acordou = WaitForSingleObject(fim, static_cast<DWORD>(ms) + 15000) ==
                         WAIT_OBJECT_0;
    const ULONGLONG total = GetTickCount64() - inicio;

    for (const Pagina& pg : paginas) {
        DWORD antigo = 0;
        VirtualProtect(pg.addr, pg.tam, pg.prot, &antigo);
    }
    marca("D_acordou");
    // integridade so nas paginas nao-gravaveis (headers + secoes RX/R)
    bool intacto = memcmp(base, original.data(),
                    nt->OptionalHeader.SizeOfHeaders) == 0;
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sec[i].Characteristics & IMAGE_SCN_MEM_WRITE) continue;
        const size_t off = sec[i].VirtualAddress;
        size_t tam = sec[i].Misc.VirtualSize;
        if (off >= len) continue;
        if (off + tam > len) tam = static_cast<size_t>(len - off);
        if (tam && memcmp(base + off, original.data() + off, tam) != 0) intacto = false;
    }
    const unsigned long long mz_depois = scan_mz(base, len);
    const unsigned long long pe_depois = scan_pe(base, len);
    const unsigned long long str_depois = scan_strings(base, len, needles);

    // retoma as workers e mede o progresso do contador
    for (HANDLE t : workers) ResumeThread(t);
    Sleep(200);
    const LONG ticks_depois = g_ticks;

    std::printf(
        "{\"ok\":true,\"ms\":%llu,\"imagem\":%llu,\"antes\":{\"mz\":%llu,\"pe\":%llu,"
        "\"strings\":%llu},\"durante\":{\"mz\":%llu,\"pe\":%llu,\"strings\":%llu,"
        "\"prot\":\"0x%lx\"},\"depois\":{\"mz\":%llu,\"pe\":%llu,\"strings\":%llu,"
        "\"intacto\":%s},\"threads\":{\"vivas\":%ld,\"ticks_antes\":%ld,"
        "\"ticks_suspensas\":%ld,\"ticks_depois\":%ld,\"retomaram\":%s},"
        "\"acordou\":%s,\"total_ms\":%llu}\n",
        static_cast<unsigned long long>(ms), len, mz_antes, pe_antes, str_antes, p.mz,
        p.pe, p.strings, p.protect_during, mz_depois, pe_depois, str_depois,
        intacto ? "true" : "false", g_vivas, ticks_antes, ticks_suspensas, ticks_depois,
        ticks_depois > ticks_suspensas ? "true" : "false", acordou ? "true" : "false",
        total);
    WaitForSingleObject(thread, 2000);
    return 0;
}
