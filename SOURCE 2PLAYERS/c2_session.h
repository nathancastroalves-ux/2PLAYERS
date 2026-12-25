// language: C++, file: c2_session.h
#ifndef C2_SESSION_H
#define C2_SESSION_H

#include <string>
#include <vector>

// Canal C2 com ECDH P-256 por sessao + AES-256-GCM.
// O agente gera o par efemero, recebe a chave publica do painel e deriva a
// chave de sessao (SHA-256 do segredo ECDH). Tudo em memoria.
namespace c2 {

// Gera o par efemero. Devolve a publica do agente em base64 (ponto 0x04||X||Y).
bool iniciar(std::string* publica_b64);

// Deriva a chave de sessao a partir da publica do painel (base64). A chave
// publica do agente e passada junto para o painel no handshake.
bool derivar(const std::string& publica_painel_b64);

// AES-256-GCM: devolve base64(nonce12||tag16||ciphertext).
std::string cifrar(const std::string& texto);

// Decifra; devolve false se o tag nao bater.
bool decifrar(const std::string& b64, std::string* texto);

// Ultimo erro legivel (diagnostico).
std::string erro();

}  // namespace c2

#endif
