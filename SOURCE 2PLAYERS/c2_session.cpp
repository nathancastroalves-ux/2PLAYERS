// language: C++, file: c2_session.cpp, target: Windows x64, MSVC/MinGW
// ECDH P-256 (CNG) + SHA-256(segredo) como chave de sessao + AES-256-GCM.
#include "c2_session.h"
#include "crypto.h"

#include <windows.h>
#include <bcrypt.h>

#include <cstring>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

#ifndef BCRYPT_KDF_RAW_SECRET
#define BCRYPT_KDF_RAW_SECRET L"TRUNCATE"
#endif

namespace {

BCRYPT_ALG_HANDLE g_alg = nullptr;
BCRYPT_KEY_HANDLE g_priv = nullptr;
std::vector<BYTE> g_chave;
std::string g_erro;

bool falhar(const char* texto) {
    g_erro = texto;
    return false;
}

bool sha256(const std::vector<BYTE>& dados, std::vector<BYTE>& saida) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
        return false;
    if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    saida.resize(32);
    const bool ok =
        BCryptHashData(hash, const_cast<PUCHAR>(dados.data()),
                       static_cast<ULONG>(dados.size()), 0) == 0 &&
        BCryptFinishHash(hash, saida.data(), 32, 0) == 0;
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (!ok) saida.clear();
    return ok;
}

// ECC public blob do CNG: header + X[32] little-endian + Y[32] little-endian.
std::vector<BYTE> ponto_para_blob(const std::vector<BYTE>& ponto) {
    std::vector<BYTE> blob(sizeof(BCRYPT_ECCKEY_BLOB) + 64);
    auto* hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
    hdr->dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
    hdr->cbKey = 32;
    BYTE* x = blob.data() + sizeof(BCRYPT_ECCKEY_BLOB);
    BYTE* y = x + 32;
    for (int i = 0; i < 32; ++i) {
        x[i] = ponto[1 + i];              // ordem do blob do CNG
        y[i] = ponto[33 + i];
    }
    return blob;
}

std::vector<BYTE> blob_para_ponto(const std::vector<BYTE>& blob) {
    if (blob.size() < sizeof(BCRYPT_ECCKEY_BLOB) + 64) return {};
    const BYTE* x = blob.data() + sizeof(BCRYPT_ECCKEY_BLOB);
    const BYTE* y = x + 32;
    std::vector<BYTE> ponto(65);
    ponto[0] = 4;
    for (int i = 0; i < 32; ++i) {
        ponto[1 + i] = x[i];
        ponto[33 + i] = y[i];
    }
    return ponto;
}

}  // namespace

namespace c2 {

std::string erro() { return g_erro; }

bool iniciar(std::string* publica_b64) {
    g_erro.clear();
    if (g_alg) {
        BCryptDestroyKey(g_priv);
        BCryptCloseAlgorithmProvider(g_alg, 0);
        g_alg = nullptr;
        g_priv = nullptr;
    }
    if (BCryptOpenAlgorithmProvider(&g_alg, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0) != 0)
        return falhar("BCryptOpenAlgorithmProvider ECDH");
    if (BCryptGenerateKeyPair(g_alg, &g_priv, 256, 0) != 0)
        return falhar("BCryptGenerateKeyPair");
    if (BCryptFinalizeKeyPair(g_priv, 0) != 0) return falhar("BCryptFinalizeKeyPair");

    ULONG n = 0;
    if (BCryptExportKey(g_priv, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &n, 0) != 0)
        return falhar("export tamanho");
    std::vector<BYTE> blob(n);
    if (BCryptExportKey(g_priv, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob.data(), n, &n, 0) != 0)
        return falhar("export");
    const auto ponto = blob_para_ponto(blob);
    if (ponto.size() != 65) return falhar("ponto invalido");
    if (publica_b64) *publica_b64 = b64_encode(ponto);
    return true;
}

bool derivar(const std::string& publica_painel_b64) {
    g_erro.clear();
    if (!g_priv) return falhar("sem chave efemera");
    const auto ponto = b64_decode(publica_painel_b64);
    if (ponto.size() != 65 || ponto[0] != 4) return falhar("publica do painel invalida");
    const auto blob = ponto_para_blob(ponto);
    BCRYPT_KEY_HANDLE pub = nullptr;
    if (BCryptImportKeyPair(g_alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &pub,
                            const_cast<PUCHAR>(blob.data()),
                            static_cast<ULONG>(blob.size()), 0) != 0) {
        return falhar("BCryptImportKeyPair");
    }
    BCRYPT_SECRET_HANDLE segredo = nullptr;
    if (BCryptSecretAgreement(g_priv, pub, &segredo, 0) != 0) {
        BCryptDestroyKey(pub);
        return falhar("BCryptSecretAgreement");
    }
    std::vector<BYTE> bruto(32);
    ULONG obtidos = 0;
    const NTSTATUS st = BCryptDeriveKey(segredo, BCRYPT_KDF_RAW_SECRET, nullptr,
                                        bruto.data(), static_cast<ULONG>(bruto.size()),
                                        &obtidos, 0);
    BCryptDestroySecret(segredo);
    BCryptDestroyKey(pub);
    if (st != 0 || obtidos != 32) return falhar("BCryptDeriveKey RAW");
    // CNG entrega o segredo little-endian; o painel ve big-endian. Normaliza.
    std::vector<BYTE> be(bruto.rbegin(), bruto.rend());
    if (!sha256(be, g_chave)) return falhar("sha256");
    return true;
}

std::string cifrar(const std::string& texto) {
    if (g_chave.size() != 32) {
        g_erro = "sem chave";
        return {};
    }
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0)
        return {};
    BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                      reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                      sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (BCryptGenerateSymmetricKey(alg, &key, nullptr, 0, g_chave.data(),
                                   static_cast<ULONG>(g_chave.size()), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return {};
    }
    BYTE nonce[12] = {};
    BCryptGenRandom(nullptr, nonce, sizeof(nonce), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    std::vector<BYTE> ct(texto.size());
    BYTE tag[16] = {};
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce;
    info.cbNonce = sizeof(nonce);
    info.pbTag = tag;
    info.cbTag = sizeof(tag);
    ULONG escrito = 0;
    const NTSTATUS st = BCryptEncrypt(
        key, reinterpret_cast<PUCHAR>(const_cast<char*>(texto.data())),
        static_cast<ULONG>(texto.size()), &info, nullptr, 0, ct.data(),
        static_cast<ULONG>(ct.size()), &escrito, 0);
    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (st != 0) return {};
    std::vector<BYTE> pacote;
    pacote.insert(pacote.end(), nonce, nonce + sizeof(nonce));
    pacote.insert(pacote.end(), tag, tag + sizeof(tag));
    pacote.insert(pacote.end(), ct.begin(), ct.begin() + escrito);
    return b64_encode(pacote);
}

bool decifrar(const std::string& b64, std::string* texto) {
    if (g_chave.size() != 32) return falhar("sem chave");
    const auto pacote = b64_decode(b64);
    if (pacote.size() < 12 + 16) return falhar("pacote curto");
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0)
        return falhar("aes");
    BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                      reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                      sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (BCryptGenerateSymmetricKey(alg, &key, nullptr, 0, g_chave.data(),
                                   static_cast<ULONG>(g_chave.size()), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return falhar("chave aes");
    }
    std::vector<BYTE> claro(pacote.size() - 28);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = const_cast<PUCHAR>(pacote.data());
    info.cbNonce = 12;
    info.pbTag = const_cast<PUCHAR>(pacote.data() + 12);
    info.cbTag = 16;
    ULONG escrito = 0;
    const NTSTATUS st = BCryptDecrypt(
        key, const_cast<PUCHAR>(pacote.data() + 28),
        static_cast<ULONG>(pacote.size() - 28), &info, nullptr, 0, claro.data(),
        static_cast<ULONG>(claro.size()), &escrito, 0);
    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (st != 0) return falhar("tag invalido");
    claro.resize(escrito);
    if (texto) texto->assign(reinterpret_cast<char*>(claro.data()), claro.size());
    return true;
}

}  // namespace c2
