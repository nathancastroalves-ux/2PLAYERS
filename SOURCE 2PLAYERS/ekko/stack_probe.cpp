// language: C++, file: stack_probe.cpp, target: Windows x64, MinGW g++ 16
// Prova do stack spoof no eixo que importa para ETW/EDR: o endereco de retorno
// que o kernel registra no syscall.
//   ANTES  syscall executado de um stub copiado para memoria propria (RWX):
//          retorno cai em memoria sem backer -> 1 moldura orfa
//   DEPOIS syscall executado no gadget "syscall; ret" da ntdll (como o spoof
//          de retorno faz): retorno cai dentro da ntdll -> 0 moldura orfa
// Mede tambem o suporte a CET/shadow stack do processo.
#include <windows.h>
#include <psapi.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

struct Modulo {
    uintptr_t base;
    size_t tamanho;
    wchar_t nome[MAX_PATH];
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

bool tem_backer(const std::vector<Modulo>& mods, uintptr_t endereco, std::wstring* nome) {
    for (const Modulo& m : mods) {
        if (endereco >= m.base && endereco < m.base + m.tamanho) {
            if (nome) *nome = m.nome;
            return true;
        }
    }
    return false;
}

uint32_t ssn_de(const char* nome) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    const BYTE* fn = reinterpret_cast<const BYTE*>(GetProcAddress(nt, nome));
    if (!fn) return 0;
    for (int i = 0; i < 32; ++i) {
        if (fn[i] == 0x4C && fn[i + 1] == 0x8B && fn[i + 2] == 0xD1 &&
            fn[i + 3] == 0xB8) {
            uint32_t ssn = 0;
            memcpy(&ssn, fn + i + 4, 4);
            return ssn;
        }
    }
    return 0;
}

// Acha o par "0F 05 C3" (syscall; ret) da ntdll: e o ponto de retorno que o
// kernel registra quando o syscall vem do gadget em vez do nosso stub.
uintptr_t gadget_syscall_ret() {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    const BYTE* base = reinterpret_cast<const BYTE*>(nt);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt_hdr = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const BYTE* texto = base + nt_hdr->OptionalHeader.BaseOfCode;
    const size_t tamanho = nt_hdr->OptionalHeader.SizeOfCode;
    for (size_t i = 0; i + 3 < tamanho; ++i) {
        if (texto[i] == 0x0F && texto[i + 1] == 0x05 && texto[i + 2] == 0xC3) {
            return reinterpret_cast<uintptr_t>(texto + i);
        }
    }
    return 0;
}

// Copia para RWX um stub real de syscall (mov r10,rcx; mov eax,ssn; syscall;
// mov rax,[rsp]; ret) e devolve o endereco de retorno que o kernel vai gravar
// (o byte seguinte ao syscall, dentro do stub copiado).
uintptr_t executar_stub_em_rwx(uint32_t ssn, uintptr_t* endereco_retorno) {
    unsigned char codigo[] = {
        0x4C, 0x8B, 0xD1,                    // mov r10, rcx
        0xB8, 0, 0, 0, 0,                    // mov eax, ssn
        0x0F, 0x05,                          // syscall
        0xC3                                 // ret (retorno do kernel = mem+10)
    };
    memcpy(codigo + 4, &ssn, 4);
    void* mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE,
                             PAGE_EXECUTE_READWRITE);
    if (!mem) return 0;
    memcpy(mem, codigo, sizeof(codigo));
    auto fn = reinterpret_cast<long (*)(unsigned long, void*, unsigned long,
                                        unsigned long*)>(mem);
    unsigned long retorno = 0;
    std::vector<unsigned char> buffer(256 * 1024);
    const long status = fn(5 /*SystemProcessInformation*/, buffer.data(), static_cast<unsigned long>(buffer.size()),
                           &retorno);
    *endereco_retorno = reinterpret_cast<uintptr_t>(mem) + 10;  // depois do syscall
    VirtualFree(mem, 0, MEM_RELEASE);
    return status;
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const std::vector<Modulo> mods = modulos();
    const uint32_t ssn = ssn_de("NtQuerySystemInformation");
    if (!ssn) {
        std::printf("{\"ok\":false,\"erro\":\"ssn\"}\n");
        return 1;
    }

    uintptr_t ret_stub = 0;
    const long status_stub = executar_stub_em_rwx(ssn, &ret_stub);
    std::wstring backer_stub;
    const bool stub_backer = tem_backer(mods, ret_stub, &backer_stub);

    const uintptr_t gadget = gadget_syscall_ret();
    const uintptr_t ret_gadget = gadget ? gadget + 2 : 0;  // ret da ntdll
    std::wstring backer_gadget;
    const bool gadget_backer = ret_gadget && tem_backer(mods, ret_gadget, &backer_gadget);

    // Molduras da pilha do chamador (o que um unwinder ve hoje, fora o syscall).
    void* frames[32] = {};
    const USHORT n_frames = RtlCaptureStackBackTrace(1, 32, frames, nullptr);
    unsigned orfas_pilha = 0;
    for (USHORT i = 0; i < n_frames; ++i) {
        if (!tem_backer(mods, reinterpret_cast<uintptr_t>(frames[i]), nullptr))
            ++orfas_pilha;
    }

    // CET / shadow stack: suporte do processo (Win10 nao implementa; reporta).
    int shadow_stack = 0;
    using MitigationFn = BOOL(WINAPI*)(HANDLE, int, PVOID, SIZE_T);
    auto mitigation = reinterpret_cast<MitigationFn>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                       "GetProcessMitigationPolicy"));
    const BOOL ss_ok = mitigation
                           ? mitigation(GetCurrentProcess(), 16, &shadow_stack,
                                        sizeof(shadow_stack))
                           : FALSE;
    BOOL cet_habilitou = FALSE;
    DWORD cet_erro = 0;
    struct ShadowStackPolicy { DWORD flags; } politica{};
    politica.flags = 1;  // EnableUserShadowStack
    using SetMitigationFn = BOOL(WINAPI*)(int, PVOID, SIZE_T);
    auto set_mitigation = reinterpret_cast<SetMitigationFn>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                       "SetProcessMitigationPolicy"));
    if (set_mitigation) {
        cet_habilitou = set_mitigation(16, &politica, sizeof(politica));
        cet_erro = GetLastError();
    }
    int shadow_stack_depois = 0;
    if (mitigation) mitigation(GetCurrentProcess(), 16, &shadow_stack_depois, sizeof(shadow_stack_depois));

    std::printf(
        "{\"ok\":true,\"ssn\":%u,\"antes\":{\"retorno\":\"0x%llx\",\"backer\":%s,"
        "\"orfas_syscall\":%d},\"depois\":{\"gadget\":\"0x%llx\",\"retorno\":"
        "\"0x%llx\",\"modulo\":\"%ls\",\"backer\":%s,\"orfas_syscall\":%d},"
        "\"pilha\":{\"frames\":%u,\"orfas\":%u},\"cet\":{\"consulta_ok\":%s,"
        "\"valor\":%d,\"valor_depois\":%d,\"habilitou\":%s,\"erro\":%lu},\"status\":\"0x%08lx\"}\n",
        ssn, static_cast<unsigned long long>(ret_stub),
        stub_backer ? "true" : "false", stub_backer ? 0 : 1,
        static_cast<unsigned long long>(gadget),
        static_cast<unsigned long long>(ret_gadget),
        gadget_backer ? backer_gadget.c_str() : L"",
        gadget_backer ? "true" : "false", gadget_backer ? 0 : 1,
        static_cast<unsigned>(n_frames), orfas_pilha,
        ss_ok ? "true" : "false", shadow_stack, shadow_stack_depois,
        cet_habilitou ? "true" : "false", cet_erro,
        static_cast<unsigned long>(status_stub));
    return 0;
}
