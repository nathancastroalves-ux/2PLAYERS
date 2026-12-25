// language: C++, file: test_c2_session.cpp
// Cliente de prova do canal C2: handshake ECDH P-256 contra o painel (Node),
// troca AES-256-GCM e verifica que adulteracao no ciphertext e rejeitada.
#include <windows.h>
#include <winhttp.h>

#include <cstdio>
#include <string>

#include "c2_session.h"

#pragma comment(lib, "winhttp.lib")

namespace {

std::string http(const std::wstring& host, INTERNET_PORT porta, const wchar_t* verbo,
                 const wchar_t* caminho, const std::string& corpo) {
    HINTERNET sessao = WinHttpOpen(L"2p-c2/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                   WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!sessao) return {};
    HINTERNET conexao = WinHttpConnect(sessao, host.c_str(), porta, 0);
    if (!conexao) { WinHttpCloseHandle(sessao); return {}; }
    HINTERNET req = WinHttpOpenRequest(conexao, verbo, caminho, nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!req) { WinHttpCloseHandle(conexao); WinHttpCloseHandle(sessao); return {}; }
    WinHttpAddRequestHeaders(req, L"Content-Type: application/json",
                             static_cast<DWORD>(-1), WINHTTP_ADDREQ_FLAG_ADD);
    const BOOL enviou = WinHttpSendRequest(
        req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
        const_cast<char*>(corpo.data()), static_cast<DWORD>(corpo.size()),
        static_cast<DWORD>(corpo.size()), 0);
    std::string saida;
    if (enviou && WinHttpReceiveResponse(req, nullptr)) {
        for (;;) {
            DWORD disponivel = 0;
            if (!WinHttpQueryDataAvailable(req, &disponivel) || disponivel == 0) break;
            std::string pedaco(disponivel, 0);
            DWORD lidos = 0;
            if (!WinHttpReadData(req, &pedaco[0], disponivel, &lidos) || lidos == 0) break;
            pedaco.resize(lidos);
            saida += pedaco;
        }
    }
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conexao);
    WinHttpCloseHandle(sessao);
    return saida;
}

std::string json_campo(const std::string& json, const char* campo) {
    const std::string chave = std::string("\"") + campo + "\":\"";
    size_t p = json.find(chave);
    if (p == std::string::npos) return {};
    p += chave.size();
    const size_t fim = json.find('"', p);
    if (fim == std::string::npos) return {};
    return json.substr(p, fim - p);
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const int porta = argc > 1 ? _wtoi(argv[1]) : 8793;
    std::string pub_agente;
    if (!c2::iniciar(&pub_agente)) {
        std::printf("{\"ok\":false,\"erro\":\"iniciar\",\"msg\":\"%s\"}\n", c2::erro().c_str());
        return 1;
    }
    const std::string resp = http(L"127.0.0.1", static_cast<INTERNET_PORT>(porta), L"POST",
                                  L"/handshake", "{\"pub\":\"" + pub_agente + "\"}");
    const std::string pub_painel = json_campo(resp, "pub");
    const std::string sid = json_campo(resp, "sid");
    if (pub_painel.empty() || sid.empty()) {
        std::printf("{\"ok\":false,\"erro\":\"handshake\",\"resp\":\"%s\"}\n", resp.c_str());
        return 2;
    }
    if (!c2::derivar(pub_painel)) {
        std::printf("{\"ok\":false,\"erro\":\"derivar\",\"msg\":\"%s\"}\n", c2::erro().c_str());
        return 3;
    }
    const std::string claro = "hello-2players-" + sid.substr(0, 8);
    const std::string ct = c2::cifrar(claro);
    if (ct.empty()) {
        std::printf("{\"ok\":false,\"erro\":\"cifrar\"}\n");
        return 4;
    }
    const std::string echo = http(L"127.0.0.1", static_cast<INTERNET_PORT>(porta), L"POST",
                                  L"/echo", "{\"sid\":\"" + sid + "\",\"ct\":\"" + ct + "\"}");
    const std::string ct_servidor = json_campo(echo, "ct");
    std::string resposta;
    const bool decifrou = !ct_servidor.empty() && c2::decifrar(ct_servidor, &resposta);

    // adulteracao: muda um caractere do ciphertext
    std::string adulterado = ct;
    if (!adulterado.empty()) adulterado[adulterado.size() - 2] =
        adulterado[adulterado.size() - 2] == 'A' ? 'B' : 'A';
    const std::string recusa = http(L"127.0.0.1", static_cast<INTERNET_PORT>(porta), L"POST",
                                    L"/echo", "{\"sid\":\"" + sid + "\",\"ct\":\"" + adulterado + "\"}");

    const bool ok = decifrou && resposta == "pong:" + claro &&
                    recusa.find("\"ok\":false") != std::string::npos;
    std::printf(
        "{\"ok\":%s,\"sid\":\"%s\",\"ct_difere\":%s,\"resposta\":\"%s\","
        "\"adulterado_recusado\":%s}\n",
        ok ? "true" : "false", sid.c_str(),
        ct != claro ? "true" : "false", resposta.c_str(),
        recusa.find("\"ok\":false") != std::string::npos ? "true" : "false");
    return ok ? 0 : 5;
}
