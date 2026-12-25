// language: C++, file: cet_probe.cpp, target: Windows x64, MinGW g++ 16
// Decide se o CET/shadow stack esta ENFORCED.
//   viola: troca [rsp] pelo endereco de alvo() e faz ret. Sem CET, alvo() roda e
//          sai com 42; com CET, o ret nao casa com a pilha sombra e o processo
//          morre antes de alvo().
//   safe : troca [rsp], faz o syscall e restaura antes do ret (mecanismo do
//          spoof do projeto). Tem de sobreviver nos dois estados.
// Cada modo roda em processo filho; o pai compara os codigos de saida.
#include <windows.h>
#include <psapi.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

extern "C" void alvo() { ExitProcess(42); }

uint32_t ssn_de(const char* nome) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    const BYTE* fn = reinterpret_cast<const BYTE*>(GetProcAddress(nt, nome));
    for (int i = 0; i < 32 && fn; ++i) {
        if (fn[i] == 0x4C && fn[i + 1] == 0x8B && fn[i + 2] == 0xD1 &&
            fn[i + 3] == 0xB8) {
            uint32_t ssn = 0;
            memcpy(&ssn, fn + i + 4, 4);
            return ssn;
        }
    }
    return 0;
}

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

bool enable_shadow_stack(int* depois) {
    using SetFn = BOOL(WINAPI*)(int, PVOID, SIZE_T);
    using GetFn = BOOL(WINAPI*)(HANDLE, int, PVOID, SIZE_T);
    auto setp = reinterpret_cast<SetFn>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetProcessMitigationPolicy"));
    auto getp = reinterpret_cast<GetFn>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetProcessMitigationPolicy"));
    DWORD flags = 1;
    const BOOL ok = setp ? setp(16, &flags, sizeof(flags)) : FALSE;
    int valor = 0;
    if (getp) getp(GetCurrentProcess(), 16, &valor, sizeof(valor));
    if (depois) *depois = valor;
    return ok != FALSE;
}

int rodar_viola() {
    // mov rax, alvo; mov [rsp], rax; ret
    BYTE codigo[] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,
                     0x48, 0x89, 0x04, 0x24, 0xC3};
    const uintptr_t alvo_addr = reinterpret_cast<uintptr_t>(&alvo);
    memcpy(codigo + 2, &alvo_addr, 8);
    void* mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE,
                             PAGE_EXECUTE_READWRITE);
    if (!mem) return 91;
    memcpy(mem, codigo, sizeof(codigo));
    reinterpret_cast<void (*)()>(mem)();
    return 92;  // nunca chega aqui: alvo() sai com 42 ou o processo morre
}

int rodar_safe() {
    // Sem tocar na pilha: trampolim salta para o gadget "syscall; ret" da
    // ntdll. O kernel registra o retorno dentro da ntdll (modulo com backer) e
    // o par call/ret da pilha sombra continua intacto.
    const uint32_t ssn = ssn_de("NtQuerySystemInformation");
    const uintptr_t gadget = gadget_syscall_ret();
    if (!ssn || !gadget) return 90;
    BYTE codigo[32] = {};
    size_t p = 0;
    const BYTE cabeca[] = {0x4C, 0x8B, 0xD1, 0xB8};
    memcpy(codigo + p, cabeca, sizeof(cabeca)); p += sizeof(cabeca);
    memcpy(codigo + p, &ssn, 4); p += 4;
    const BYTE carrega[] = {0x49, 0xBB};  // mov r11, gadget (nao mexe no RAX=ssn)
    memcpy(codigo + p, carrega, sizeof(carrega)); p += sizeof(carrega);
    memcpy(codigo + p, &gadget, 8); p += 8;
    const BYTE pula[] = {0x41, 0xFF, 0xE3};  // jmp r11
    memcpy(codigo + p, pula, sizeof(pula)); p += sizeof(pula);

    void* mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE,
                             PAGE_EXECUTE_READWRITE);
    if (!mem) return 91;
    memcpy(mem, codigo, p);
    auto fn = reinterpret_cast<long (*)(unsigned long, void*, unsigned long,
                                        unsigned long*)>(mem);
    unsigned char buffer[64] = {};
    unsigned long retorno = 0;
    fn(0, buffer, sizeof(buffer), &retorno);
    return 0;
}
std::string self_path() {
    wchar_t path[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    const int n = WideCharToMultiByte(CP_UTF8, 0, path, -1, nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(n - 1), 0);
    WideCharToMultiByte(CP_UTF8, 0, path, -1, &out[0], n, nullptr, nullptr);
    return out;
}

}  // namespace

int main(int argc, char** argv) {
    const std::string modo = argc > 1 ? argv[1] : "";
    const bool nocet = modo.find("-nocet") != std::string::npos;
    if (modo.rfind("viola", 0) == 0 || modo.rfind("safe", 0) == 0) {
        int valor = 0;
        if (!nocet) {
            enable_shadow_stack(&valor);
            if (valor != 1) return 77;  // politica nao pegou
        }
        return modo.rfind("viola", 0) == 0 ? rodar_viola() : rodar_safe();
    }

    auto filho = [](const std::string& m) -> DWORD {
        STARTUPINFOA si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        std::string cmd = "\"" + self_path() + "\" " + m;
        if (!CreateProcessA(nullptr, &cmd[0], nullptr, nullptr, TRUE, 0, nullptr,
                            nullptr, &si, &pi)) {
            return 0xFFFFFFFF;
        }
        WaitForSingleObject(pi.hProcess, 20000);
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return code;
    };

    const DWORD viola = filho("viola");
    const DWORD safe = filho("safe");
    const DWORD viola_nocet = filho("viola-nocet");
    const DWORD safe_nocet = filho("safe-nocet");
    // sem CET: viola chega em alvo() e sai 42; com CET: morre antes.
    // 77 = a politica nao pegou no filho; 42 = nao houve violacao (sem CET).
    const bool enforced = viola != 42 && viola != 77;
    std::printf(
        "{\"ok\":true,\"viola\":\"0x%08lx\",\"safe\":\"0x%08lx\","
        "\"viola_nocet\":\"0x%08lx\",\"safe_nocet\":\"0x%08lx\","
        "\"enforced\":%s}\n",
        viola, safe, viola_nocet, safe_nocet, enforced ? "true" : "false");
    return 0;
}
