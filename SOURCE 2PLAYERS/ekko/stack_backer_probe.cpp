// language: C++, file: stack_backer_probe.cpp, target: Windows x64, MinGW g++ 16
// Item 1 do plano: frames de CHAMADOR sem backer no agente mapeado.
//   privado : wrapper em alocacao RWX (analogo ao payload mapeado) -> orfao
//   stomp   : wrapper + UNWIND_INFO proprios no slack de uma DLL carregada,
//             com RtlAddFunctionTable -> frame resolve para a DLL e o unwinder
//             tem metadados corretos (funciona tambem na VM com CET).
#include <windows.h>
#include <psapi.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

struct Params {
    uintptr_t captura_fn;
    void* frames;
    unsigned long max;
    unsigned long count;
};

struct Modulo {
    uintptr_t base;
    size_t tamanho;
    wchar_t nome[MAX_PATH];
};

struct UnwindCode {
    unsigned char offset;
    unsigned char op_info;  // (info << 4) | op
};

struct UnwindInfo {
    unsigned char version_flags;  // version 1, flags 0
    unsigned char prolog_size;
    unsigned char count_codes;
    unsigned char frame;
    UnwindCode codes[4];
};

struct RuntimeFunction {
    unsigned int begin;
    unsigned int end;
    unsigned int unwind;
};

std::vector<Modulo> modulos() {
    std::vector<Modulo> lista;
    HMODULE mods[1024] = {};
    DWORD needed = 0;
    if (!EnumProcessModulesEx(GetCurrentProcess(), mods, sizeof(mods), &needed,
                              LIST_MODULES_ALL))
        return lista;
    const DWORD n = needed / sizeof(HMODULE);
    for (DWORD i = 0; i < n && i < 1024; ++i) {
        MODULEINFO info{};
        if (!GetModuleInformation(GetCurrentProcess(), mods[i], &info, sizeof(info)))
            continue;
        Modulo m{};
        m.base = reinterpret_cast<uintptr_t>(info.lpBaseOfDll);
        m.tamanho = info.SizeOfImage;
        GetModuleBaseNameW(GetCurrentProcess(), mods[i], m.nome, MAX_PATH);
        lista.push_back(m);
    }
    return lista;
}

bool backer(const std::vector<Modulo>& mods, uintptr_t endereco, std::wstring* nome) {
    for (const Modulo& m : mods) {
        if (endereco >= m.base && endereco < m.base + m.tamanho) {
            if (nome) *nome = m.nome;
            return true;
        }
    }
    return false;
}

unsigned orfas_das_frames(const std::vector<Modulo>& mods, void** frames, unsigned n) {
    unsigned total = 0;
    for (unsigned i = 0; i < n; ++i) {
        if (!backer(mods, reinterpret_cast<uintptr_t>(frames[i]), nullptr)) ++total;
    }
    return total;
}

// push rbx; push r12; sub rsp,0x28; ...; call [rbx]; ...; ret
std::vector<unsigned char> wrapper_bytes() {
    return {
        0x53,                                  // push rbx
        0x41, 0x54,                            // push r12
        0x48, 0x83, 0xEC, 0x28,                // sub rsp,0x28
        0x48, 0x89, 0xCB,                      // mov rbx,rcx
        0x4C, 0x8B, 0x23,                      // mov r12,[rbx]
        0x33, 0xC9,                            // xor ecx,ecx
        0x8B, 0x53, 0x10,                      // mov edx,[rbx+16]
        0x4C, 0x8B, 0x43, 0x08,                // mov r8,[rbx+8]
        0x45, 0x33, 0xC9,                      // xor r9d,r9d
        0x41, 0xFF, 0xD4,                      // call r12
        0x66, 0x89, 0x43, 0x14,                // mov [rbx+20],ax
        0x48, 0x83, 0xC4, 0x28,                // add rsp,0x28
        0x41, 0x5C,                            // pop r12
        0x5B,                                  // pop rbx
        0xC3                                   // ret
    };
}

// Slack no fim da secao executavel (VirtualSize - SizeOfRawData), alinhado.
bool achar_slack(HMODULE dll, DWORD* rva, DWORD* disponivel) {
    // Regiao gravavel e sem .pdata (dados): o unwinder cai na function table
    // dinamica que registramos, e o endereco continua dentro do modulo.
    const auto* base = reinterpret_cast<const unsigned char*>(dll);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (!(sec[i].Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
        if (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) continue;
        DWORD tam = sec[i].Misc.VirtualSize;
        if (tam < 0x400) continue;
        *rva = sec[i].VirtualAddress + 0x100;
        *disponivel = tam - 0x100;
        return true;
    }
    return false;
}
unsigned medir_privado(const std::vector<Modulo>& mods, const void* captura,
                       void** frames, unsigned max, unsigned* frames_out) {
    void* mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE,
                             PAGE_EXECUTE_READWRITE);
    if (!mem) return 0xFFFFFFFF;
    const auto codigo = wrapper_bytes();
    memcpy(mem, codigo.data(), codigo.size());
    Params p{reinterpret_cast<uintptr_t>(captura), frames, max, 0};
    reinterpret_cast<void (*)(Params*)>(mem)(&p);
    VirtualFree(mem, 0, MEM_RELEASE);
    *frames_out = p.count;
    return p.count ? orfas_das_frames(mods, frames, p.count) : 0xFFFFFFFE;
}

unsigned medir_stomp(const std::vector<Modulo>& mods, const void* captura,
                     void** frames, unsigned max, unsigned* frames_out,
                     std::wstring* usado) {
    using AddTableFn = BOOLEAN(NTAPI*)(PRUNTIME_FUNCTION, DWORD, DWORD64);
    using DelTableFn = BOOLEAN(NTAPI*)(PRUNTIME_FUNCTION);
    auto add_table = reinterpret_cast<AddTableFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlAddFunctionTable"));
    auto del_table = reinterpret_cast<DelTableFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlDeleteFunctionTable"));
    if (!add_table) return 0xFFFFFFFB;

    const auto codigo = wrapper_bytes();
    const size_t precisa = codigo.size() + sizeof(UnwindInfo) + 0x20;

    struct Candidato { HMODULE dll; DWORD rva; DWORD disp; };
    std::vector<Candidato> candidatos;
    HMODULE mods_pe[1024] = {};
    DWORD needed = 0;
    if (!EnumProcessModulesEx(GetCurrentProcess(), mods_pe, sizeof(mods_pe), &needed,
                              LIST_MODULES_ALL))
        return 0xFFFFFFF8;
    const DWORD n = needed / sizeof(HMODULE);
    for (DWORD i = 0; i < n && i < 1024; ++i) {
        DWORD rva = 0, disp = 0;
        if (!achar_slack(mods_pe[i], &rva, &disp)) continue;
        { wchar_t dbg[MAX_PATH] = {}; GetModuleBaseNameW(GetCurrentProcess(), mods_pe[i], dbg, MAX_PATH); std::fprintf(stderr, "slack %ls disp=0x%lx rva=0x%lx\\n", dbg, disp, rva); }
        if (disp < precisa) continue;
        candidatos.push_back({mods_pe[i], rva, disp});
    }
    // Maior slack primeiro; qualquer modulo serve para o teste.
    for (size_t i = 0; i + 1 < candidatos.size(); ++i) {
        for (size_t j = i + 1; j < candidatos.size(); ++j) {
            if (candidatos[j].disp > candidatos[i].disp) {
                const Candidato t = candidatos[i];
                candidatos[i] = candidatos[j];
                candidatos[j] = t;
            }
        }
    }

    for (const Candidato& cand : candidatos) {
        const uintptr_t base = reinterpret_cast<uintptr_t>(cand.dll);
        auto* alvo = reinterpret_cast<unsigned char*>(base + cand.rva);
        const size_t total = codigo.size() + sizeof(UnwindInfo);
        DWORD velho = 0;
        if (!VirtualProtect(alvo, total, PAGE_EXECUTE_READWRITE, &velho)) continue;

        unsigned char salvo[512] = {};
        memcpy(salvo, alvo, total);
        memcpy(alvo, codigo.data(), codigo.size());

        UnwindInfo ui{};
        ui.version_flags = 1;
        ui.prolog_size = 4;
        ui.count_codes = 3;
        ui.frame = 0;
        ui.codes[0] = {4, static_cast<unsigned char>((5 << 4) | 2)};
        ui.codes[1] = {2, static_cast<unsigned char>((12 << 4) | 0)};
        ui.codes[2] = {1, static_cast<unsigned char>((3 << 4) | 0)};
        ui.codes[3] = {0, 0};
        const DWORD rva_unwind = cand.rva + static_cast<DWORD>(codigo.size());
        memcpy(reinterpret_cast<void*>(base + rva_unwind), &ui, sizeof(ui));

        RuntimeFunction rf{};
        rf.begin = cand.rva;
        rf.end = cand.rva + static_cast<DWORD>(codigo.size());
        rf.unwind = rva_unwind;
        const BOOLEAN registrou = add_table(
            reinterpret_cast<PRUNTIME_FUNCTION>(&rf), 1,
            static_cast<DWORD64>(base));
        FlushInstructionCache(GetCurrentProcess(), alvo, codigo.size());

        Params p{reinterpret_cast<uintptr_t>(captura), frames, max, 0};
        reinterpret_cast<void (*)(Params*)>(alvo)(&p);
        *frames_out = p.count;
        if (del_table) del_table(reinterpret_cast<PRUNTIME_FUNCTION>(&rf));
        memcpy(alvo, salvo, total);
        VirtualProtect(alvo, total, velho, &velho);
        FlushInstructionCache(GetCurrentProcess(), alvo, total);
        if (!registrou) return 0xFFFFFFFA;
        if (usado) {
            wchar_t nome[MAX_PATH] = {};
            GetModuleBaseNameW(GetCurrentProcess(), cand.dll, nome, MAX_PATH);
            *usado = nome;
        }
        return p.count ? orfas_das_frames(mods, frames, p.count) : 0xFFFFFFFE;
    }
    return 0xFFFFFFF9;
}
}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const void* captura = reinterpret_cast<const void*>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCaptureStackBackTrace"));
    if (!captura) {
        std::printf("{\"ok\":false,\"erro\":\"captura\"}\n");
        return 1;
    }
    for (const wchar_t* n : {L"version.dll", L"winhttp.dll", L"crypt32.dll",
                             L"secur32.dll", L"ws2_32.dll", L"userenv.dll"}) {
        LoadLibraryW(n);  // entram no snapshot antes da medicao
    }
    const std::vector<Modulo> mods = modulos();

    void* frames_priv[64] = {};
    void* frames_stomp[64] = {};
    unsigned priv_frames = 0, stomp_frames = 0;
    std::wstring dll;
    const unsigned priv = medir_privado(mods, captura, frames_priv, 64, &priv_frames);
    const unsigned stomp = medir_stomp(mods, captura, frames_stomp, 64, &stomp_frames,
                                       &dll);

    std::printf(
        "{\"ok\":true,\"privado\":{\"orfas\":%u,\"frames\":%u},"
        "\"stomp\":{\"orfas\":%u,\"frames\":%u},\"dll\":\"%ls\","
        "\"priv0\":\"0x%llx\",\"stomp0\":\"0x%llx\",\"stomp1\":\"0x%llx\"}\n",
        priv, priv_frames, stomp, stomp_frames, dll.c_str(),
        static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(frames_priv[0])),
        static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(frames_stomp[0])),
        static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(frames_stomp[1])));
    return 0;
}
