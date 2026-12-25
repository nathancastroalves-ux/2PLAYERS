// language: C++, file: capabilities.cpp, target: Windows 10/11 x64
// Le o estado real das defesas que mudam a estrategia do agente. Tudo por
// registro/servico local + WMI local no namespace do Defender, sem rede e sem
// PowerShell. O resultado e cacheado por 60 s e entra no heartbeat como
// "capabilities".
#include "capabilities.h"

#include <windows.h>
#include <winhttp.h>
#include <winsvc.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <iterator>
#include <map>
#include <mutex>

namespace cap {
namespace {

constexpr unsigned long kCacheMs = 60'000;
const char* kC003 = "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb";
const char* k9E6C = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2";
const char* k0144 = "01443614-cd74-433a-b99e-2ecdc07bfc25";

std::string narrow(const wchar_t* text) {
    if (!text || !*text) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string out(static_cast<size_t>(n - 1), 0);
    WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), n - 1, nullptr, nullptr);
    return out;
}

std::string lower(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char ch) {
        return static_cast<char>(ch >= 'A' && ch <= 'Z' ? ch - 'A' + 'a' : ch);
    });
    return text;
}

std::string json_escape(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (char ch : text) {
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(ch) < 0x20) {
                    char buf[8] = {};
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned char>(ch));
                    out += buf;
                } else {
                    out += ch;
                }
        }
    }
    return out;
}

std::string upper_guid(std::wstring guid) {
    if (!guid.empty() && guid.front() == L'{') guid.erase(guid.begin());
    if (!guid.empty() && guid.back() == L'}') guid.pop_back();
    return lower(narrow(guid.c_str()));
}

bool read_text(HKEY root, const wchar_t* subkey, const wchar_t* name, std::wstring& value) {
    wchar_t data[128] = {};
    DWORD size = sizeof(data);
    const LSTATUS status = RegGetValueW(root, subkey, name, RRF_RT_REG_SZ, nullptr,
                                        data, &size);
    if (status != ERROR_SUCCESS) return false;
    value = data;
    return true;
}

bool read_dword(HKEY root, const wchar_t* subkey, const wchar_t* name, DWORD& value) {
    DWORD data = 0;
    DWORD size = sizeof(data);
    const LSTATUS status = RegGetValueW(root, subkey, name,
                                        RRF_RT_REG_DWORD, nullptr, &data, &size);
    if (status != ERROR_SUCCESS) return false;
    value = data;
    return true;
}

// Estado real do RTP pelo WMI do Defender. O valor de politica que o agente
// escreve pode ser ignorado pelo Tamper Protection; o WMI devolve o estado
// efetivo. Fallback: registro (ver build()).
bool query_defender_realtime_wmi(bool& realtime) {
    const HRESULT init = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool owns_com = SUCCEEDED(init);
    if (FAILED(init) && init != RPC_E_CHANGED_MODE) return false;
    IWbemLocator* locator = nullptr;
    IWbemServices* services = nullptr;
    IEnumWbemClassObject* enumerator = nullptr;
    IWbemClassObject* object = nullptr;
    bool found = false;
    do {
        if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_IWbemLocator,
                                    reinterpret_cast<void**>(&locator))) ||
            !locator) {
            break;
        }
        BSTR ns = SysAllocString(L"ROOT\\Microsoft\\Windows\\Defender");
        const HRESULT connected =
            locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr,
                                   nullptr, &services);
        SysFreeString(ns);
        if (FAILED(connected) || !services) break;
        CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                          RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
                          nullptr, EOAC_NONE);
        BSTR language = SysAllocString(L"WQL");
        BSTR query = SysAllocString(
            L"SELECT RealTimeProtectionEnabled FROM MSFT_MpComputerStatus");
        const HRESULT queried = services->ExecQuery(
            language, query,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr,
            &enumerator);
        SysFreeString(language);
        SysFreeString(query);
        if (FAILED(queried) || !enumerator) break;
        ULONG returned = 0;
        const HRESULT next = enumerator->Next(5000, 1, &object, &returned);
        if (SUCCEEDED(next) && object && returned) {
            VARIANT value;
            VariantInit(&value);
            if (SUCCEEDED(object->Get(L"RealTimeProtectionEnabled", 0, &value,
                                      nullptr, nullptr))) {
                if (value.vt == VT_BOOL) {
                    realtime = value.boolVal != VARIANT_FALSE;
                    found = true;
                } else if (value.vt == VT_I4 || value.vt == VT_UI4) {
                    realtime = value.lVal != 0;
                    found = true;
                }
                VariantClear(&value);
            }
        }
    } while (false);
    if (object) object->Release();
    if (enumerator) enumerator->Release();
    if (services) services->Release();
    if (locator) locator->Release();
    if (owns_com) CoUninitialize();
    return found;
}

bool read_dword_value_name(HKEY key, const std::wstring& name, DWORD& value) {
    DWORD data = 0;
    DWORD size = sizeof(data);
    DWORD type = 0;
    if (RegQueryValueExW(key, name.c_str(), nullptr, &type,
                         reinterpret_cast<LPBYTE>(&data), &size) != ERROR_SUCCESS) {
        return false;
    }
    if (type == REG_DWORD) {
        value = data;
        return true;
    }
    if (type == REG_SZ) {
        wchar_t text[32] = {};
        DWORD text_size = sizeof(text);
        if (RegQueryValueExW(key, name.c_str(), nullptr, &type,
                             reinterpret_cast<LPBYTE>(text), &text_size) == ERROR_SUCCESS) {
            value = static_cast<DWORD>(_wtoi(text));
            return true;
        }
    }
    return false;
}

void load_asr_key(const wchar_t* subkey, std::map<std::string, DWORD>& rules,
                  bool override_existing) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return;
    }
    for (DWORD index = 0;; ++index) {
        wchar_t name[256] = {};
        DWORD name_len = static_cast<DWORD>(std::size(name));
        const LSTATUS status = RegEnumValueW(key, index, name, &name_len, nullptr,
                                             nullptr, nullptr, nullptr);
        if (status == ERROR_NO_MORE_ITEMS) break;
        if (status != ERROR_SUCCESS) continue;
        if (!name[0]) continue;
        const std::string id = upper_guid(name);
        if (!override_existing && rules.count(id)) continue;
        DWORD action = 0;
        if (read_dword_value_name(key, name, action)) {
            rules[id] = action;
        }
    }
    RegCloseKey(key);
}

std::string now_iso() {
    const std::time_t t = std::time(nullptr);
    const std::tm* tm = std::gmtime(&t);
    if (!tm) return {};
    char buf[32] = {};
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", tm);
    return buf;
}

void probe_proxy(Probe& out) {
    out.proxy_mode = "unknown";
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG cfg{};
    if (!WinHttpGetIEProxyConfigForCurrentUser(&cfg)) {
        out.proxy_mode = "direct";
        return;
    }
    if (cfg.lpszAutoConfigUrl && *cfg.lpszAutoConfigUrl) {
        out.proxy_mode = "pac";
        out.proxy_server = narrow(cfg.lpszAutoConfigUrl);
    } else if (cfg.lpszProxy && *cfg.lpszProxy) {
        out.proxy_mode = "manual";
        out.proxy_server = narrow(cfg.lpszProxy);
    } else if (cfg.fAutoDetect) {
        out.proxy_mode = "auto";
    } else {
        out.proxy_mode = "direct";
    }
    if (cfg.lpszAutoConfigUrl) GlobalFree(cfg.lpszAutoConfigUrl);
    if (cfg.lpszProxy) GlobalFree(cfg.lpszProxy);
    if (cfg.lpszProxyBypass) GlobalFree(cfg.lpszProxyBypass);
}

Probe build() {
    Probe out;
    out.validated = now_iso();

    std::wstring build_text;
    if (read_text(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                  L"CurrentBuildNumber", build_text)) {
        out.build = static_cast<unsigned long>(_wtoi(build_text.c_str()));
    } else if (read_text(HKEY_LOCAL_MACHINE,
                         L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                         L"CurrentBuild", build_text)) {
        out.build = static_cast<unsigned long>(_wtoi(build_text.c_str()));
    }

    // Defender: servico WinDefend + leitura da preferencia de tempo real.
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE service = OpenServiceW(scm, L"WinDefend", SERVICE_QUERY_STATUS);
        if (service) {
            SERVICE_STATUS_PROCESS status{};
            DWORD needed = 0;
            if (QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
                                     reinterpret_cast<LPBYTE>(&status), sizeof(status),
                                     &needed)) {
                out.defender_known = true;
                out.defender_running = status.dwCurrentState == SERVICE_RUNNING;
            }
            CloseServiceHandle(service);
        }
        CloseServiceHandle(scm);
    }

    bool realtime_runtime = false;
    if (out.defender_running && query_defender_realtime_wmi(realtime_runtime)) {
        out.realtime_known = true;
        out.realtime = realtime_runtime;
    } else {
        DWORD disable_rt = 0;
        bool have_rt = false;
        const wchar_t* policy_rt =
            L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection";
        const wchar_t* local_rt =
            L"SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection";
        if (read_dword(HKEY_LOCAL_MACHINE, policy_rt, L"DisableRealtimeMonitoring", disable_rt)) {
            have_rt = true;
        } else if (read_dword(HKEY_LOCAL_MACHINE, local_rt, L"DisableRealtimeMonitoring",
                              disable_rt)) {
            have_rt = true;
        }
        if (have_rt) {
            out.realtime_known = true;
            out.realtime = disable_rt == 0;
        }
    }

    // SAC (state: 0 off, 1 enforced, 2 evaluation).
    DWORD sac_value = 0;
    if (read_dword(HKEY_LOCAL_MACHINE,
                   L"SYSTEM\\CurrentControlSet\\Control\\CI\\Policy",
                   L"VerifiedAndReputablePolicyState", sac_value)) {
        out.sac_state = static_cast<int>(sac_value);
    } else {
        out.sac_state = 0;
    }

    // LSA protection (RunAsPPL / RunAsPPLBoot).
    DWORD run_as_ppl = 0, run_as_ppl_boot = 0;
    read_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Lsa",
               L"RunAsPPL", run_as_ppl);
    read_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Lsa",
               L"RunAsPPLBoot", run_as_ppl_boot);
    out.lsa_protected = run_as_ppl != 0 || run_as_ppl_boot != 0;

    // VBS / HVCI.
    DWORD vbs = 0, hvci = 0;
    if (read_dword(HKEY_LOCAL_MACHINE,
                   L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
                   L"EnableVirtualizationBasedSecurity", vbs)) {
        out.vbs = vbs == 1;
    }
    if (read_dword(HKEY_LOCAL_MACHINE,
                   L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
                   L"Enabled", hvci)) {
        out.hvci = hvci == 1;
    }

    // Administrator Protection (26H2): TypeOfAdminApprovalMode=2.
    DWORD approval = 0;
    if (read_dword(HKEY_LOCAL_MACHINE,
                   L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                   L"TypeOfAdminApprovalMode", approval)) {
        out.admin_approval_mode = static_cast<int>(approval);
    }

    // MOTW no proprio modulo: ADS Zone.Identifier no executavel carregado.
    {
        std::wstring path(MAX_PATH, L'\0');
        for (;;) {
            const DWORD copied = GetModuleFileNameW(nullptr, path.data(),
                                                    static_cast<DWORD>(path.size()));
            if (copied == 0) break;
            if (copied < path.size()) {
                path.resize(copied);
                break;
            }
            path.resize(path.size() * 2);
        }
        if (!path.empty()) {
            HANDLE zone = CreateFileW((path + L":Zone.Identifier").c_str(),
                                      GENERIC_READ,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (zone != INVALID_HANDLE_VALUE) {
                out.motw = true;
                CloseHandle(zone);
            }
        }
    }

    probe_proxy(out);

    // ASR: politica primeiro, depois regras locais (politica vence).
    std::map<std::string, DWORD> rules;
    load_asr_key(L"SOFTWARE\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules",
                 rules, false);
    load_asr_key(L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules",
                 rules, true);
    const DWORD c003 = rules.count(kC003) ? rules[kC003] : 0;
    const DWORD e9c6 = rules.count(k9E6C) ? rules[k9E6C] : 0;
    const DWORD d0144 = rules.count(k0144) ? rules[k0144] : 0;
    for (const auto& [id, action] : rules) {
        if (action == 1) out.asr_block.push_back(id);
        else if (action == 2) out.asr_audit.push_back(id);
    }

    if (c003 == 1) {
        out.reasons.push_back(
            "ASR C003 em Block: loader/ferramentas copiadas sem assinatura bloqueados");
    }
    if (e9c6 == 1) {
        out.reasons.push_back(
            "ASR 9E6C em Block: dump direto do LSASS bloqueado; usar WerFaultSecure");
    }
    if (d0144 == 1) {
        out.reasons.push_back(
            "ASR 0144 em Block: prevalencia/reputacao exigida de binario sem assinatura");
    }
    if (out.sac_state == 1) {
        out.reasons.push_back(
            "SAC enforced: binario sem assinatura/reputacao pode ser bloqueado");
    }
    if (out.lsa_protected) {
        out.reasons.push_back(
            "LSA protection (RunAsPPL ativa): OpenProcess no LSASS negado; rota werfaultsecure");
    }
    if (out.admin_approval_mode == 2) {
        out.reasons.push_back(
            "Administrator Protection ativa (TypeOfAdminApprovalMode=2): elevacao classica degradada");
    }

    out.summary = out.reasons.empty() ? "ok" : "degraded";
    out.lsass_strategy = out.lsa_protected ? "werfaultsecure" : "ntopenprocess";
    return out;
}

std::string list_json(const std::vector<std::string>& values) {
    std::string out = "[";
    for (size_t i = 0; i < values.size(); ++i) {
        if (i) out += ",";
        out += "\"" + json_escape(values[i]) + "\"";
    }
    out += "]";
    return out;
}

}  // namespace

Probe probe(bool refresh) {
    static Probe cached;
    static unsigned long long stamp = 0;
    static std::mutex lock;
    std::lock_guard<std::mutex> guard(lock);
    const unsigned long long now = GetTickCount64();
    if (refresh || stamp == 0 || now - stamp > kCacheMs) {
        cached = build();
        stamp = now;
    }
    return cached;
}

bool asr_blocked(const std::string& guid) {
    const std::string needle = lower(guid);
    const Probe snapshot = probe();
    for (const std::string& item : snapshot.asr_block) {
        if (item == needle) return true;
    }
    return false;
}

std::string json(bool refresh) {
    const Probe p = probe(refresh);
    const char* sac = "unknown";
    if (p.sac_state == 0) sac = "off";
    else if (p.sac_state == 1) sac = "enforced";
    else if (p.sac_state == 2) sac = "evaluation";
    std::string out = "{\"summary\":\"" + json_escape(p.summary) + "\"";
    out += ",\"build\":" + std::to_string(p.build);
    out += ",\"defender\":{\"service\":" + std::string(p.defender_running ? "true" : "false");
    out += ",\"service_known\":" + std::string(p.defender_known ? "true" : "false");
    out += ",\"realtime\":" + std::string(p.realtime ? "true" : "false");
    out += ",\"realtime_known\":" + std::string(p.realtime_known ? "true" : "false") + "}";
    out += ",\"sac\":{\"state\":\"" + std::string(sac) + "\",\"value\":" +
           std::to_string(p.sac_state) + "}";
    out += ",\"lsa_protection\":" + std::string(p.lsa_protected ? "true" : "false");
    out += ",\"vbs\":" + std::string(p.vbs ? "true" : "false");
    out += ",\"hvci\":" + std::string(p.hvci ? "true" : "false");
    out += ",\"admin_protection\":" +
           std::string(p.admin_approval_mode == 2 ? "true" : "false");
    out += ",\"admin_approval_mode\":" + std::to_string(p.admin_approval_mode);
    out += ",\"motw\":" + std::string(p.motw ? "true" : "false");
    out += ",\"proxy\":{\"mode\":\"" + json_escape(p.proxy_mode) + "\",\"server\":\"" +
           json_escape(p.proxy_server) + "\"}";
    out += ",\"asr\":{\"block\":" + list_json(p.asr_block) +
           ",\"audit\":" + list_json(p.asr_audit) + "}";
    out += ",\"strategies\":{\"lsass\":\"" + json_escape(p.lsass_strategy) + "\"}";
    out += ",\"reasons\":" + list_json(p.reasons);
    out += ",\"validated\":\"" + json_escape(p.validated) + "\"}";
    return out;
}

}  // namespace cap
