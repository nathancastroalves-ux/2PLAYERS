// language: C++, file: tpm_identity.cpp
// Chave de identidade por agente no TPM 2.0 (CNG Platform Crypto Provider).
// A chave privada nunca sai do TPM; o agente exporta apenas a publica e assina
// a auto-atestacao (SHA-256, ECDSA P-256, assinatura raw r||s).

#include "tpm_identity.h"

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

#include <cstdio>
#include <mutex>
#include <string>
#include <vector>

#ifndef MS_PLATFORM_CRYPTO_PROVIDER
#define MS_PLATFORM_CRYPTO_PROVIDER L"Microsoft Platform Crypto Provider"
#endif

namespace {

std::mutex g_tpm_cache_mutex;
std::string g_tpm_cached_id;
std::string g_tpm_cached_json;

std::string hex_bytes(const unsigned char* data, size_t size) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (size_t i = 0; i < size; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0f]);
    }
    return out;
}

std::string tpm_fail(unsigned long status, const char* detail) {
    char buffer[160] = {};
    std::snprintf(buffer, sizeof(buffer),
                  "{\"available\":false,\"error\":\"%s:0x%08lx\"}", detail, status);
    return buffer;
}

std::string tpm_build(const std::string& agent_id) {
    NCRYPT_PROV_HANDLE provider = 0;
    NCRYPT_KEY_HANDLE key = 0;
    SECURITY_STATUS status = NCryptOpenStorageProvider(
        &provider, MS_PLATFORM_CRYPTO_PROVIDER, 0);
    if (status != ERROR_SUCCESS) return tpm_fail(static_cast<unsigned long>(status), "provider");

    const std::string key_id = "2P-" + (agent_id.empty() ? std::string("AGENT") : agent_id);
    std::wstring key_name(key_id.begin(), key_id.end());
    status = NCryptOpenKey(provider, &key, key_name.c_str(), 0, 0);
    if (status != ERROR_SUCCESS) {
        key = 0;
        status = NCryptCreatePersistedKey(
            provider, &key, NCRYPT_ECDSA_P256_ALGORITHM, key_name.c_str(), 0, 0);
        if (status != ERROR_SUCCESS) {
            NCryptFreeObject(provider);
            return tpm_fail(static_cast<unsigned long>(status), "create");
        }
        status = NCryptFinalizeKey(key, 0);
        if (status != ERROR_SUCCESS) {
            NCryptFreeObject(key);
            NCryptFreeObject(provider);
            return tpm_fail(static_cast<unsigned long>(status), "finalize");
        }
    }

    DWORD blob_size = 0;
    status = NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, nullptr, 0,
                             &blob_size, 0);
    if (status != ERROR_SUCCESS || blob_size < 72) {
        NCryptFreeObject(key);
        NCryptFreeObject(provider);
        return tpm_fail(static_cast<unsigned long>(status), "export-size");
    }
    std::vector<unsigned char> blob(blob_size);
    status = NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, blob.data(),
                             blob_size, &blob_size, 0);
    if (status != ERROR_SUCCESS || blob_size < 72) {
        NCryptFreeObject(key);
        NCryptFreeObject(provider);
        return tpm_fail(static_cast<unsigned long>(status), "export");
    }
    // BCRYPT_ECCKEY_BLOB: dwMagic, cbKey=32, X[32], Y[32].
    const unsigned char* x = blob.data() + 8;
    const unsigned char* y = blob.data() + 40;
    const std::string x_hex = hex_bytes(x, 32);
    const std::string y_hex = hex_bytes(y, 32);

    const std::string message = "2PLAYERS-TPM|" + agent_id + "|" + x_hex + "|" + y_hex;

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    unsigned char digest[32] = {};
    status = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status != ERROR_SUCCESS) {
        NCryptFreeObject(key);
        NCryptFreeObject(provider);
        return tpm_fail(static_cast<unsigned long>(status), "sha-open");
    }
    status = BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0);
    if (status != ERROR_SUCCESS ||
        BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(message.data())),
                       static_cast<ULONG>(message.size()), 0) != 0 ||
        BCryptFinishHash(hash, digest, sizeof(digest), 0) != 0) {
        if (hash) BCryptDestroyHash(hash);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        NCryptFreeObject(key);
        NCryptFreeObject(provider);
        return tpm_fail(static_cast<unsigned long>(status), "sha");
    }
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);

    DWORD sig_size = 0;
    status = NCryptSignHash(key, nullptr, digest, sizeof(digest), nullptr, 0,
                            &sig_size, 0);
    if (status != ERROR_SUCCESS || sig_size < 16 || sig_size > 256) {
        NCryptFreeObject(key);
        NCryptFreeObject(provider);
        return tpm_fail(static_cast<unsigned long>(status), "sign-size");
    }
    std::vector<unsigned char> signature(sig_size);
    status = NCryptSignHash(key, nullptr, digest, sizeof(digest), signature.data(),
                            sig_size, &sig_size, 0);
    NCryptFreeObject(key);
    NCryptFreeObject(provider);
    if (status != ERROR_SUCCESS) {
        return tpm_fail(static_cast<unsigned long>(status), "sign");
    }

    const std::string sig_hex = hex_bytes(signature.data(), sig_size);
    return std::string("{\"available\":true,\"alg\":\"ES256\",\"x\":\"") + x_hex +
           "\",\"y\":\"" + y_hex + "\",\"msg\":\"" + message + "\",\"sig\":\"" +
           sig_hex + "\"}";
}

}  // namespace

std::string tpm_identity_json(const std::string& agent_id) {
    {
        std::lock_guard<std::mutex> lock(g_tpm_cache_mutex);
        if (!g_tpm_cached_json.empty() && g_tpm_cached_id == agent_id) {
            return g_tpm_cached_json;
        }
    }
    std::string built = tpm_build(agent_id);
    if (built.find("\"available\":true") != std::string::npos) {
        std::lock_guard<std::mutex> lock(g_tpm_cache_mutex);
        g_tpm_cached_id = agent_id;
        g_tpm_cached_json = built;
    }
    return built;
}
