// language: C++, file: tpm_identity.h
// Identidade por agente: chave ECDSA P-256 persistida no TPM 2.0 via
// Microsoft Platform Crypto Provider (CNG). Devolve JSON com chave publica e
// auto-atestacao assinada para o painel verificar.

#ifndef TPM_IDENTITY_H
#define TPM_IDENTITY_H

#include <string>

// JSON: {"available":true,"alg":"ES256","x":"<64 hex>","y":"<64 hex>",
//        "msg":"2PLAYERS-TPM|<id>|<x>|<y>","sig":"<128 hex>"}
// ou {"available":false,"error":"..."}.
std::string tpm_identity_json(const std::string& agent_id);

#endif
