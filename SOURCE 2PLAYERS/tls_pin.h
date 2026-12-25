// language: C++, file: tls_pin.h
#ifndef TLS_PIN_H
#define TLS_PIN_H

#include <windows.h>
#include <winhttp.h>
#include <string>

// Confere um ou mais pins SHA-256 (lista separada por virgula/ponto-e-virgula)
// contra o certificado do servidor. Fail closed em lista vazia/malformada.
bool tls_pin_verify(HINTERNET request, const std::string& pin_hex, std::string* erro);

// Pin configurado no ambiente (GRABBER_TLS_PIN) ou vazio.
std::string tls_pin_from_env();

// Aplica o certificado de cliente (PFX de GRABBER_CLIENT_PFX) e, quando ha pin,
// desliga a validacao de cadeia/CN do WinHTTP (o pin vira a ancora de confianca).
bool tls_apply_request(HINTERNET request, std::string* erro);

// Persiste o PFX (base64/config) em ProgramData\2Players para o agente achar
// depois de reiniciar/servico. Devolve true se nao havia PFX a persistir.
bool tls_persist_client_from_env(std::string* erro);

#endif
