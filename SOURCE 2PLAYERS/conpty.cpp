// language: C++, file: conpty.cpp
// Shell por pseudo console (ConPTY).
//
// Fluxo: dois pipes sincronos -> CreatePseudoConsole -> processo filho criado
// com STARTUPINFOEXW + PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE e
// EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW -> thread dedicada drenando
// o pipe de saida -> ClosePseudoConsole no fim.
//
// Compatibilidade: CreatePseudoConsole/ClosePseudoConsole vem de GetProcAddress
// em kernel32 (nenhuma importacao estatica). O exe continua rodando em Windows
// anterior ao 10 1809 e devolve {"ok":false,"error":"conpty indisponivel"}.
//
// O projeto compila com -fno-exceptions: nada aqui depende de excecoes.

#include "conpty.h"

#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <string>

namespace {

// ---------------------------------------------------------------------------
// API do ConPTY, resolvida em runtime
// ---------------------------------------------------------------------------

// PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE so aparece no SDK com NTDDI_WIN10_RS5 e o
// MinGW-W64 compila com _WIN32_WINNT 0x0601 por padrao. Valor equivalente a
// ProcThreadAttributeValue(ProcThreadAttributePseudoConsole=22, FALSE, TRUE, FALSE).
#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE ((DWORD)0x00020016)
#endif

using pty_handle = void*;  // HPCON: handle opaco, do tamanho de um HANDLE

using create_pseudo_console_fn = HRESULT(WINAPI*)(COORD, HANDLE, HANDLE, DWORD, pty_handle*);
using close_pseudo_console_fn = void(WINAPI*)(pty_handle);

struct conpty_api {
    create_pseudo_console_fn criar = nullptr;
    close_pseudo_console_fn fechar = nullptr;
};

// GetProcAddress devolve FARPROC; passar por void* evita o aviso
// -Wcast-function-type de conversao direta entre assinaturas diferentes.
template <typename fn>
fn obter_proc(HMODULE modulo, const char* nome) {
    return reinterpret_cast<fn>(reinterpret_cast<void*>(GetProcAddress(modulo, nome)));
}

// Ausencia de qualquer um dos simbolos = Windows sem ConPTY (ou kernel32
// antigo). Nao e erro de build nem de link: so indisponibilidade em runtime.
bool carregar_conpty(conpty_api& api) {
    const HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    if (!kernel) return false;
    api.criar = obter_proc<create_pseudo_console_fn>(kernel, "CreatePseudoConsole");
    api.fechar = obter_proc<close_pseudo_console_fn>(kernel, "ClosePseudoConsole");
    return api.criar != nullptr && api.fechar != nullptr;
}

// ---------------------------------------------------------------------------
// Utilitarios
// ---------------------------------------------------------------------------

std::string erro_win32(const char* prefixo) {
    const DWORD codigo = GetLastError();
    return std::string(prefixo) + " (erro " + std::to_string(codigo) + ")";
}

std::string erro_hr(const char* prefixo, HRESULT hr) {
    char codigo[16];
    std::snprintf(codigo, sizeof(codigo), "0x%08lX",
                  static_cast<unsigned long>(hr));
    return std::string(prefixo) + " (" + codigo + ")";
}

std::string resultado_erro(const std::string& erro) {
    // Mensagens sao nossas e curtas, mas escapam por seguranca.
    std::string out = "{\"ok\":false,\"error\":\"";
    for (const char ch : erro) {
        if (ch == '"' || ch == '\\') out.push_back('\\');
        if (static_cast<unsigned char>(ch) >= 0x20) out.push_back(ch);
    }
    out += "\"}";
    return out;
}

bool comeca_com_ps(const std::string& comando) {
    return comando.size() >= 3 &&
           (comando[0] == 'p' || comando[0] == 'P') &&
           (comando[1] == 's' || comando[1] == 'S') &&
           comando[2] == ':';
}

std::wstring widen_utf8(const std::string& texto) {
    if (texto.empty()) return std::wstring();
    const int tamanho = static_cast<int>(texto.size());
    const int largura = MultiByteToWideChar(CP_UTF8, 0, texto.data(), tamanho,
                                            nullptr, 0);
    if (largura <= 0) return std::wstring();
    std::wstring saida(static_cast<size_t>(largura), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, texto.data(), tamanho, saida.data(), largura);
    return saida;
}

std::wstring diretorio_sistema() {
    wchar_t buffer[MAX_PATH] = {};
    const UINT tamanho = GetSystemDirectoryW(buffer, MAX_PATH);
    if (tamanho == 0 || tamanho >= MAX_PATH) return L"C:\\Windows\\System32";
    return std::wstring(buffer, tamanho);
}

std::string base64_bytes(const unsigned char* dados, size_t tamanho) {
    static const char kTabela[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string saida;
    saida.reserve(((tamanho + 2) / 3) * 4);
    for (size_t i = 0; i < tamanho; i += 3) {
        const unsigned int b0 = dados[i];
        const unsigned int b1 = (i + 1 < tamanho) ? dados[i + 1] : 0;
        const unsigned int b2 = (i + 2 < tamanho) ? dados[i + 2] : 0;
        const unsigned int tripla = (b0 << 16) | (b1 << 8) | b2;
        saida.push_back(kTabela[(tripla >> 18) & 0x3F]);
        saida.push_back(kTabela[(tripla >> 12) & 0x3F]);
        saida.push_back((i + 1 < tamanho) ? kTabela[(tripla >> 6) & 0x3F] : '=');
        saida.push_back((i + 2 < tamanho) ? kTabela[tripla & 0x3F] : '=');
    }
    return saida;
}

// -EncodedCommand usa UTF-16LE em base64: nenhum script precisa de quoting.
std::string base64_utf16le(const std::wstring& texto) {
    std::string bytes;
    bytes.reserve(texto.size() * 2);
    for (const wchar_t unidade : texto) {
        bytes.push_back(static_cast<char>(unidade & 0xFF));
        bytes.push_back(static_cast<char>((unidade >> 8) & 0xFF));
    }
    return base64_bytes(reinterpret_cast<const unsigned char*>(bytes.data()),
                        bytes.size());
}

// cmd.exe /c <command>, ou powershell para a forma "ps:<script>".
// Devolve linha vazia quando o comando nao tem nada executavel.
std::wstring montar_comando(const std::string& comando, std::wstring& aplicativo) {
    const std::wstring sistema = diretorio_sistema();
    if (comeca_com_ps(comando)) {
        size_t inicio = 3;
        while (inicio < comando.size() &&
               (comando[inicio] == ' ' || comando[inicio] == '\t')) {
            ++inicio;
        }
        const std::string script = comando.substr(inicio);
        if (script.empty()) return std::wstring();
        aplicativo = sistema + L"\\WindowsPowerShell\\v1.0\\powershell.exe";
        return L"\"" + aplicativo +
               L"\" -NoProfile -NonInteractive -ExecutionPolicy Bypass "
               L"-EncodedCommand " +
               widen_utf8(base64_utf16le(widen_utf8(script)));
    }
    aplicativo = sistema + L"\\cmd.exe";
    return L"\"" + aplicativo + L"\" /c " + widen_utf8(comando);
}

// ---------------------------------------------------------------------------
// Saida -> JSON
// ---------------------------------------------------------------------------

// ConPTY entrega UTF-8, mas um comando pode vazar bytes crus. Garantir UTF-8
// valido evita JSON que o painel nao consegue parsear: byte invalido vira
// U+FFFD e NUL e descartado.
void acrescentar_utf8_valido(std::string& destino, const std::string& entrada) {
    size_t i = 0;
    while (i < entrada.size()) {
        const unsigned char c = static_cast<unsigned char>(entrada[i]);
        if (c == 0) {
            ++i;
            continue;
        }
        if (c < 0x80) {
            destino.push_back(static_cast<char>(c));
            ++i;
            continue;
        }
        size_t extra = 0;
        unsigned int ponto = 0;
        if ((c & 0xE0) == 0xC0) {
            extra = 1;
            ponto = c & 0x1F;
        } else if ((c & 0xF0) == 0xE0) {
            extra = 2;
            ponto = c & 0x0F;
        } else if ((c & 0xF8) == 0xF0) {
            extra = 3;
            ponto = c & 0x07;
        } else {
            destino += "\xEF\xBF\xBD";
            ++i;
            continue;
        }
        bool valido = (i + extra < entrada.size());
        for (size_t k = 1; valido && k <= extra; ++k) {
            const unsigned char cont = static_cast<unsigned char>(entrada[i + k]);
            if ((cont & 0xC0) != 0x80) {
                valido = false;
                break;
            }
            ponto = (ponto << 6) | (cont & 0x3F);
        }
        // Recusa overlong, surrogates e fora do Unicode.
        if (valido && (ponto < 0x80 || ponto > 0x10FFFF ||
                       (ponto >= 0xD800 && ponto <= 0xDFFF))) {
            valido = false;
        }
        if (!valido) {
            destino += "\xEF\xBF\xBD";
            ++i;
            continue;
        }
        destino.append(entrada, i, extra + 1);
        i += extra + 1;
    }
}

std::string json_escape(const std::string& entrada) {
    std::string limpo;
    limpo.reserve(entrada.size() + 16);
    acrescentar_utf8_valido(limpo, entrada);

    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(limpo.size() + 16);
    for (const char ch : limpo) {
        const unsigned char c = static_cast<unsigned char>(ch);
        switch (c) {
            case '\\':
                out += "\\\\";
                break;
            case '"':
                out += "\\\"";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\n':
                out += "\\n";
                break;
            default:
                if (c < 0x20) {
                    // TAB, ESC do VT, bell e qualquer controle restante.
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0x0F]);
                    out.push_back(kHex[c & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// Posse de recursos (-fno-exceptions: RAII sem try/catch)
// ---------------------------------------------------------------------------

struct handle_guard {
    HANDLE h = nullptr;

    handle_guard() = default;
    explicit handle_guard(HANDLE handle) : h(handle) {}
    handle_guard(const handle_guard&) = delete;
    handle_guard& operator=(const handle_guard&) = delete;
    ~handle_guard() { fechar(); }

    HANDLE get() const { return h; }
    bool valido() const { return h != nullptr && h != INVALID_HANDLE_VALUE; }

    void fechar() {
        if (h != nullptr && h != INVALID_HANDLE_VALUE) CloseHandle(h);
        h = nullptr;
    }
};

struct conpty_guard {
    pty_handle hpc = nullptr;
    close_pseudo_console_fn fechar_fn = nullptr;

    conpty_guard() = default;
    conpty_guard(const conpty_guard&) = delete;
    conpty_guard& operator=(const conpty_guard&) = delete;
    ~conpty_guard() { fechar(); }

    void fechar() {
        if (hpc != nullptr && fechar_fn != nullptr) fechar_fn(hpc);
        hpc = nullptr;
    }
};

struct atributos_guard {
    LPPROC_THREAD_ATTRIBUTE_LIST lista = nullptr;
    bool inicializada = false;

    atributos_guard() = default;
    atributos_guard(const atributos_guard&) = delete;
    atributos_guard& operator=(const atributos_guard&) = delete;
    ~atributos_guard() {
        if (lista != nullptr) {
            if (inicializada) DeleteProcThreadAttributeList(lista);
            HeapFree(GetProcessHeap(), 0, lista);
        }
    }
};

// ---------------------------------------------------------------------------
// Leitura do pipe de saida
// ---------------------------------------------------------------------------

struct leitor_estado {
    HANDLE pipe = nullptr;
    CRITICAL_SECTION trava{};
    std::string dados;
};

DWORD WINAPI thread_leitura(LPVOID param) {
    leitor_estado* estado = static_cast<leitor_estado*>(param);
    char buffer[8192];
    for (;;) {
        DWORD lidos = 0;
        const BOOL ok = ReadFile(estado->pipe, buffer,
                                 static_cast<DWORD>(sizeof(buffer)), &lidos, nullptr);
        if (ok == FALSE || lidos == 0) break;  // broken pipe == EOF
        EnterCriticalSection(&estado->trava);
        estado->dados.append(buffer, lidos);
        LeaveCriticalSection(&estado->trava);
    }
    return 0;
}

}  // namespace

// ---------------------------------------------------------------------------
// op_shell_pty
// ---------------------------------------------------------------------------

std::string op_shell_pty(const std::string& command, int cols, int rows, int timeout_ms) {
    if (command.empty()) return resultado_erro("comando vazio");

    conpty_api api;
    if (!carregar_conpty(api)) return resultado_erro("conpty indisponivel");

    const int largura = (cols > 0) ? (cols > 1000 ? 1000 : cols) : 120;
    const int altura = (rows > 0) ? (rows > 1000 ? 1000 : rows) : 30;
    const int limite_ms = (timeout_ms > 0) ? timeout_ms : 30'000;

    std::wstring aplicativo;
    std::wstring linha = montar_comando(command, aplicativo);
    if (linha.empty() || aplicativo.empty()) return resultado_erro("comando vazio");

    const ULONGLONG inicio = GetTickCount64();

    // Dois canais sincronos, como o ConPTY exige: entrada e saida.
    HANDLE entrada_leitura = nullptr;  // ponta que o ConPTY usa
    HANDLE entrada_escrita = nullptr;  // nossa ponta (nunca escrevemos)
    HANDLE saida_leitura = nullptr;    // nossa ponta de leitura
    HANDLE saida_escrita = nullptr;    // ponta que o ConPTY usa

    if (!CreatePipe(&entrada_leitura, &entrada_escrita, nullptr, 0)) {
        return resultado_erro(erro_win32("CreatePipe falhou"));
    }
    handle_guard h_entrada_leitura(entrada_leitura);
    handle_guard h_entrada_escrita(entrada_escrita);

    if (!CreatePipe(&saida_leitura, &saida_escrita, nullptr, 0)) {
        return resultado_erro(erro_win32("CreatePipe falhou"));
    }
    handle_guard h_saida_leitura(saida_leitura);
    handle_guard h_saida_escrita(saida_escrita);

    conpty_guard pty;
    pty.fechar_fn = api.fechar;
    const COORD tamanho_console{static_cast<SHORT>(largura),
                                static_cast<SHORT>(altura)};
    const HRESULT hr = api.criar(tamanho_console, h_entrada_leitura.get(),
                                 h_saida_escrita.get(), 0, &pty.hpc);
    if (FAILED(hr) || pty.hpc == nullptr) {
        return resultado_erro(erro_hr("CreatePseudoConsole falhou", hr));
    }

    // Lista de atributos: tamanho primeiro, depois aloca e inicializa a mao.
    SIZE_T tamanho_atributos = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &tamanho_atributos);
    if (tamanho_atributos == 0) {
        return resultado_erro(erro_win32("InitializeProcThreadAttributeList falhou"));
    }

    atributos_guard atributos;
    atributos.lista = static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
        HeapAlloc(GetProcessHeap(), 0, tamanho_atributos));
    if (!atributos.lista) return resultado_erro("HeapAlloc falhou");

    if (!InitializeProcThreadAttributeList(atributos.lista, 1, 0,
                                           &tamanho_atributos)) {
        return resultado_erro(erro_win32("InitializeProcThreadAttributeList falhou"));
    }
    atributos.inicializada = true;

    if (!UpdateProcThreadAttribute(
            atributos.lista, 0,
            static_cast<DWORD_PTR>(PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE), &pty.hpc,
            sizeof(pty.hpc), nullptr, nullptr)) {
        return resultado_erro(erro_win32("UpdateProcThreadAttribute falhou"));
    }

    STARTUPINFOEXW info{};
    info.StartupInfo.cb = static_cast<DWORD>(sizeof(info));
    info.lpAttributeList = atributos.lista;

    PROCESS_INFORMATION processo{};
    const DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(aplicativo.c_str(), linha.data(), nullptr, nullptr, FALSE,
                        flags, nullptr, nullptr, &info.StartupInfo, &processo)) {
        return resultado_erro(erro_win32("CreateProcess falhou"));
    }
    handle_guard h_processo(processo.hProcess);
    handle_guard h_thread(processo.hThread);

    // As pontas entregues ao ConPTY valem so durante a criacao. Soltar agora
    // reduz a referencia e deixa o broken pipe/EOF acontecer no fim.
    h_entrada_leitura.fechar();
    h_saida_escrita.fechar();

    // Leitor dedicado: drena o pipe continuamente, entao o filho nunca trava
    // com o buffer cheio (o doc do ConPTY exige thread separada para isso).
    leitor_estado estado;
    estado.pipe = h_saida_leitura.get();
    InitializeCriticalSection(&estado.trava);

    handle_guard h_leitor(
        CreateThread(nullptr, 0, thread_leitura, &estado, 0, nullptr));
    if (!h_leitor.valido()) {
        DeleteCriticalSection(&estado.trava);
        TerminateProcess(h_processo.get(), 1);
        WaitForSingleObject(h_processo.get(), 2000);
        return resultado_erro("thread de leitura falhou");
    }

    // Espera o filho ate o limite. O relogio conta desde antes da criacao.
    const ULONGLONG decorrido = GetTickCount64() - inicio;
    const ULONGLONG limite = static_cast<ULONGLONG>(limite_ms);
    bool estourou = false;

    if (decorrido >= limite) {
        estourou = true;
    } else if (WaitForSingleObject(h_processo.get(),
                                   static_cast<DWORD>(limite - decorrido)) ==
               WAIT_TIMEOUT) {
        estourou = true;
    }

    DWORD codigo_saida = 0;
    if (estourou) {
        TerminateProcess(h_processo.get(), 1);
        WaitForSingleObject(h_processo.get(), 3000);
    }
    GetExitCodeProcess(h_processo.get(), &codigo_saida);

    // Fecha o pseudoconsole antes de juntar o leitor: fecha a ponta de escrita
    // e o ReadFile pega EOF, drenando o ultimo frame que o ConPTY emite.
    pty.fechar();

    bool leitor_terminou =
        WaitForSingleObject(h_leitor.get(), 3000) == WAIT_OBJECT_0;
    if (!leitor_terminou) {
        // ReadFile sincrono preso: cancelamento cooperativo primeiro.
        CancelSynchronousIo(h_leitor.get());
        leitor_terminou = WaitForSingleObject(h_leitor.get(), 3000) == WAIT_OBJECT_0;
    }
    if (!leitor_terminou) {
        // Solta a ponta de leitura para o ReadFile falhar de vez.
        h_saida_leitura.fechar();
        leitor_terminou = WaitForSingleObject(h_leitor.get(), 2000) == WAIT_OBJECT_0;
    }
    if (!leitor_terminou) {
        // Ultimo recurso para nao devolver handle/thread vazado.
        TerminateThread(h_leitor.get(), 0);
        WaitForSingleObject(h_leitor.get(), 1000);
    }

    std::string bruto;
    if (leitor_terminou) {
        EnterCriticalSection(&estado.trava);
        bruto.swap(estado.dados);
        LeaveCriticalSection(&estado.trava);
    } else {
        // Thread morta a forca: ninguem mais escreve em estado.dados.
        bruto.swap(estado.dados);
    }
    DeleteCriticalSection(&estado.trava);

    std::string json;
    json.reserve(bruto.size() + 96);
    json += "{\"ok\":true,\"output\":\"";
    json += json_escape(bruto);
    json += "\",\"exit\":";
    json += std::to_string(static_cast<unsigned long>(codigo_saida));
    json += ",\"cols\":";
    json += std::to_string(largura);
    json += ",\"rows\":";
    json += std::to_string(altura);
    if (estourou) json += ",\"timeout\":true";
    json += "}";
    return json;
}


