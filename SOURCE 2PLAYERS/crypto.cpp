#include "crypto.h"
#include <bcrypt.h>
#include <wincrypt.h>
#include <cstring>

#ifdef _MSC_VER
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#endif

bool dpapi_decrypt(const std::vector<BYTE>& in, std::vector<BYTE>& out) {
    if (in.empty()) return false;
    DATA_BLOB dIn{ (DWORD)in.size(), (BYTE*)in.data() };
    DATA_BLOB dOut{};
    if (!CryptUnprotectData(&dIn, nullptr, nullptr, nullptr, nullptr, 0, &dOut))
        return false;
    out.assign(dOut.pbData, dOut.pbData + dOut.cbData);
    LocalFree(dOut.pbData);
    return true;
}

std::vector<BYTE> b64_decode(const std::string& s) {
    std::vector<BYTE> out;
    if (s.empty()) return out;
    DWORD n = 0;
    if (!CryptStringToBinaryA(s.c_str(), (DWORD)s.size(), CRYPT_STRING_BASE64, nullptr, &n, nullptr, nullptr)) return out;
    out.resize(n);
    CryptStringToBinaryA(s.c_str(), (DWORD)s.size(), CRYPT_STRING_BASE64, out.data(), &n, nullptr, nullptr);
    out.resize(n);
    return out;
}

std::string b64_encode(const std::vector<BYTE>& bytes) {
    if (bytes.empty()) return {};
    DWORD chars = 0;
    if (!CryptBinaryToStringA(
            bytes.data(), static_cast<DWORD>(bytes.size()),
            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &chars)) {
        return {};
    }
    std::string result(chars, '\0');
    if (!CryptBinaryToStringA(
            bytes.data(), static_cast<DWORD>(bytes.size()),
            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, result.data(),
            &chars)) {
        return {};
    }
    result.resize(chars);
    while (!result.empty() && result.back() == '\0') result.pop_back();
    return result;
}

bool aes_gcm_decrypt(const std::vector<BYTE>& key, const std::vector<BYTE>& nonce, const std::vector<BYTE>& ct, const std::vector<BYTE>& tag, std::vector<BYTE>& plain) {
    plain.clear();
    if ((key.size() != 16 && key.size() != 24 && key.size() != 32) ||
        nonce.empty() || tag.empty()) {
        return false;
    }

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return false;

    NTSTATUS st = BCryptSetProperty(
        alg, BCRYPT_CHAINING_MODE,
        reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
        sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (st != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    BCRYPT_KEY_HANDLE keyH = nullptr;
    st = BCryptGenerateSymmetricKey(
        alg, &keyH, nullptr, 0, const_cast<PUCHAR>(key.data()),
        static_cast<ULONG>(key.size()), 0);
    if (st == 0) {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
        BCRYPT_INIT_AUTH_MODE_INFO(info);
        info.pbNonce = const_cast<PUCHAR>(nonce.data());
        info.cbNonce = static_cast<ULONG>(nonce.size());
        info.pbTag = const_cast<PUCHAR>(tag.data());
        info.cbTag = static_cast<ULONG>(tag.size());
        ULONG outLen = 0;
        plain.resize(ct.size());
        st = BCryptDecrypt(
            keyH, const_cast<PUCHAR>(ct.data()), static_cast<ULONG>(ct.size()),
            &info, nullptr, 0, plain.data(), static_cast<ULONG>(plain.size()),
            &outLen, 0);
        if (st == 0) {
            plain.resize(outLen);
        } else {
            plain.clear();
        }
        BCryptDestroyKey(keyH);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return st == 0;
}

std::vector<BYTE> hex_decode(const std::string& text) {
    std::vector<BYTE> out;
    if (text.size() % 2 != 0) return out;
    out.reserve(text.size() / 2);
    for (size_t i = 0; i + 1 < text.size(); i += 2) {
        auto nibble = [](char ch) -> int {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
            if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
            return -1;
        };
        const int high = nibble(text[i]);
        const int low = nibble(text[i + 1]);
        if (high < 0 || low < 0) return {};
        out.push_back(static_cast<BYTE>((high << 4) | low));
    }
    return out;
}

std::string hmac_sha256_hex(const std::vector<BYTE>& key, const std::string& message) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    BYTE digest[32] = {};
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr,
                                    BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0 &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0,
                         const_cast<PUCHAR>(key.data()),
                         static_cast<ULONG>(key.size()), 0) == 0) {
        ok = BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(message.data())),
                            static_cast<ULONG>(message.size()), 0) == 0 &&
             BCryptFinishHash(hash, digest, sizeof(digest), 0) == 0;
    }
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!ok) return {};
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (const BYTE byte : digest) {
        out.push_back(kHex[byte >> 4]);
        out.push_back(kHex[byte & 0x0f]);
    }
    return out;
}

std::string sha256_file(const std::wstring& path) {
    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};

    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<BYTE> buffer(1 << 20);
    BYTE digest[32] = {};
    bool success = false;

    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM,
                                    nullptr, 0) == 0 &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0) {
        success = true;
        for (;;) {
            DWORD read = 0;
            if (!ReadFile(file, buffer.data(),
                          static_cast<DWORD>(buffer.size()), &read, nullptr)) {
                success = false;
                break;
            }
            if (read == 0) break;
            if (BCryptHashData(hash, buffer.data(), read, 0) != 0) {
                success = false;
                break;
            }
        }
        if (success &&
            BCryptFinishHash(hash, digest, sizeof(digest), 0) != 0) {
            success = false;
        }
    }

    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    CloseHandle(file);
    if (!success) return {};

    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string result;
    result.reserve(sizeof(digest) * 2);
    for (BYTE byte : digest) {
        result.push_back(kHex[byte >> 4]);
        result.push_back(kHex[byte & 0x0f]);
    }
    return result;
}
