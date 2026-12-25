// language: C++, file: tests/discord_token_test.cpp
//
// Teste do caminho real do token do Discord: LevelDB -> Local Storage ->
// Local State -> DPAPI -> AES-256-GCM -> token em texto.
//
// Monta um LevelDB igual ao do cliente (valor com marcador 1 + JSON entre
// aspas), protege uma chave de 32 bytes com DPAPI, cifra um token de verdade
// com essa chave e confere que a extracao devolve exatamente o token digitado.
// Nao depende de conta, de internet nem de Discord instalado.

#include "../crypto.h"
#include "../discord.h"
#include "../file_utils.h"

#include <bcrypt.h>
#include <windows.h>
#include <wincrypt.h>

#include <leveldb/db.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int failures = 0;

void check(const char* name, bool condition) {
    std::printf("  %s %s\n", condition ? "ok  " : "FAIL", name);
    if (!condition) ++failures;
}

std::string b64(const std::vector<BYTE>& bytes) {
    return b64_encode(bytes);
}

bool protect(const std::vector<BYTE>& in, std::vector<BYTE>& out) {
    DATA_BLOB din{static_cast<DWORD>(in.size()),
                  const_cast<BYTE*>(in.data())};
    DATA_BLOB dout{};
    if (!CryptProtectData(&din, nullptr, nullptr, nullptr, nullptr, 0, &dout)) {
        return false;
    }
    out.assign(dout.pbData, dout.pbData + dout.cbData);
    LocalFree(dout.pbData);
    return true;
}

bool aes_gcm_encrypt(const std::vector<BYTE>& key,
                     const std::vector<BYTE>& nonce,
                     const std::vector<BYTE>& plain,
                     std::vector<BYTE>& ct, std::vector<BYTE>& tag) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) {
        return false;
    }
    NTSTATUS st = BCryptSetProperty(
        alg, BCRYPT_CHAINING_MODE,
        reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
        sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    BCRYPT_KEY_HANDLE key_handle = nullptr;
    if (st == 0) {
        st = BCryptGenerateSymmetricKey(alg, &key_handle, nullptr, 0,
                                        const_cast<PUCHAR>(key.data()),
                                        static_cast<ULONG>(key.size()), 0);
    }
    if (st != 0) {
        if (key_handle) BCryptDestroyKey(key_handle);
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    ct.assign(plain.size(), 0);
    tag.assign(16, 0);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = const_cast<PUCHAR>(nonce.data());
    info.cbNonce = static_cast<ULONG>(nonce.size());
    info.pbTag = tag.data();
    info.cbTag = static_cast<ULONG>(tag.size());
    ULONG written = 0;
    st = BCryptEncrypt(key_handle, const_cast<PUCHAR>(plain.data()),
                       static_cast<ULONG>(plain.size()), &info, nullptr, 0,
                       ct.data(), static_cast<ULONG>(ct.size()), &written, 0);
    ct.resize(written);
    BCryptDestroyKey(key_handle);
    BCryptCloseAlgorithmProvider(alg, 0);
    return st == 0;
}

void random_bytes(std::vector<BYTE>& out, size_t size) {
    out.assign(size, 0);
    BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(out.size()),
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}

bool looks_valid(const std::string& token) {
    int dots = 0;
    for (const char ch : token) {
        if (ch == '.') {
            ++dots;
            continue;
        }
        const bool ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                        (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
        if (!ok) return false;
    }
    return dots >= 1;
}

}  // namespace

int main() {
    wchar_t temp[MAX_PATH] = {};
    GetTempPathW(static_cast<DWORD>(std::size(temp)), temp);
    const std::wstring root =
        join_path(std::wstring(temp),
                  L"2p_discord_test_" + std::to_wstring(GetCurrentProcessId()));
    delete_tree(root);
    const std::wstring db_path = join_path(root, L"leveldb");
    const std::wstring local_state = join_path(root, L"Local State");
    ensure_directory(db_path);

    // token em texto (cliente antigo) e token cifrado (cliente atual)
    const std::string plain_token =
        std::string("MTAwMDAwMDAwMDAwMDAwMDAx") + ".FAKE00." + "AAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const std::string secret_token =
        std::string("MTAwMDAwMDAwMDAwMDAwMDAy") + ".FAKE01." + "BBBBBBBBBBBBBBBBBBBBBBBBBBB";

    // chave mestra protegida pelo DPAPI, no mesmo formato do Chromium
    std::vector<BYTE> master;
    random_bytes(master, 32);
    std::vector<BYTE> protected_key;
    check("DPAPI protege a chave de teste", protect(master, protected_key));
    std::vector<BYTE> wrapped;
    wrapped.push_back('D');
    wrapped.push_back('P');
    wrapped.push_back('A');
    wrapped.push_back('P');
    wrapped.push_back('I');
    wrapped.insert(wrapped.end(), protected_key.begin(), protected_key.end());

    const std::string local_state_json =
        "{\"os_crypt\":{\"encrypted_key\":\"" + b64(wrapped) +
        "\",\"audit_enabled\":false}}";
    check("Local State escrito", write_utf8_file(local_state, local_state_json));

    // valor cifrado: dQw4w9WgXcQ:base64(nonce|ct|tag)
    std::vector<BYTE> nonce;
    random_bytes(nonce, 12);
    std::vector<BYTE> ct;
    std::vector<BYTE> tag;
    const std::vector<BYTE> plain_bytes(secret_token.begin(), secret_token.end());
    check("AES-GCM cifra o token",
          aes_gcm_encrypt(master, nonce, plain_bytes, ct, tag));

    std::vector<BYTE> blob = nonce;
    blob.insert(blob.end(), ct.begin(), ct.end());
    blob.insert(blob.end(), tag.begin(), tag.end());
    const std::string encrypted_value = "dQw4w9WgXcQ:" + b64(blob);

    leveldb::Options options;
    options.create_if_missing = true;
    leveldb::DB* db = nullptr;
    const leveldb::Status status =
        leveldb::DB::Open(options, narrow_utf8(db_path), &db);
    check("LevelDB aberto para escrita", status.ok() && db != nullptr);
    if (!db) {
        delete_tree(root);
        return 1;
    }

    const std::string key_plain =
        std::string("_https://discord.com") + '\0' + '\x01' + "token";
    const std::string key_secret =
        std::string("_https://discord.com") + '\0' + "token";
    db->Put(leveldb::WriteOptions(), key_plain,
            std::string(1, '\x01') + "\"" + plain_token + "\"");
    db->Put(leveldb::WriteOptions(), key_secret,
            std::string(1, '\x01') + "\"" + encrypted_value + "\"");
    // lixo: nao pode virar token
    db->Put(leveldb::WriteOptions(),
            std::string("_https://discord.com") + '\0' + '\x02' + "token",
            std::string(1, '\x01') + "\"lixo que nao e token\"");
    delete db;

    const std::vector<std::string> tokens =
        extract_discord_tokens_mem(db_path, local_state);
    check("extraiu dois tokens", tokens.size() == 2);
    check("token em texto passou",
          std::find(tokens.begin(), tokens.end(), plain_token) != tokens.end());
    check("token CIFRADO foi decifrado",
          std::find(tokens.begin(), tokens.end(), secret_token) != tokens.end());
    for (const std::string& token : tokens) {
        check("formato de token valido", looks_valid(token));
        check("nenhum blob cifrado vazou",
              token.rfind("dQw4w9WgXcQ", 0) != 0);
    }

    // sem a chave (Local State ausente) o cifrado NAO pode sair como token
    const std::vector<std::string> no_key =
        extract_discord_tokens_mem(db_path, join_path(root, L"ausente"));
    check("sem Local State sobra apenas o token em texto", no_key.size() == 1);

    delete_tree(root);
    std::printf("\n%s\n", failures ? "FALHOU" : "todos os testes passaram");
    return failures ? 1 : 0;
}
