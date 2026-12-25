// 2PLAYERS native guard:
//  - anti-debug no processo Electron (parent PID) e em si mesmo
//  - decripta main.jsc.enc (AES-256-CBC + HMAC-SHA256) para um arquivo temp
// Compilado com MinGW. O fonte foi escrito para permitir -mllvm -irobf-* do
// Arkari/LLVM: use build-arkari.bat quando o toolchain estiver disponivel.
#include <windows.h>
#include <bcrypt.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

static const char KEY_HEX[] = "ebe8e4695993c0ddb21d25643cc06391e9734801d40d3cab404382de9de79fa8";
static const unsigned char MAGIC[8] = {'2','P','J','S','C','1',0,0};

static bool decode_hex(const char* input, std::vector<unsigned char>& output) {
    const size_t length = std::strlen(input);
    if (length % 2 != 0) return false;
    output.clear();
    output.reserve(length / 2);
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < length; i += 2) {
        const int high = nibble(input[i]);
        const int low = nibble(input[i + 1]);
        if (high < 0 || low < 0) return false;
        output.push_back(static_cast<unsigned char>((high << 4) | low));
    }
    return true;
}

static std::vector<unsigned char> read_file(const std::wstring& path) {
    std::vector<unsigned char> data;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return data;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(file);
        return data;
    }
    data.resize(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    if (!ReadFile(file, data.data(), static_cast<DWORD>(data.size()), &read, nullptr) ||
        read != data.size()) {
        data.clear();
    }
    CloseHandle(file);
    return data;
}

static bool write_file(const std::wstring& path, const unsigned char* data, size_t size) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(file, data, static_cast<DWORD>(size), &written, nullptr) &&
                    written == size;
    FlushFileBuffers(file);
    CloseHandle(file);
    return ok;
}

static bool debugger_present(DWORD parent_pid) {
    if (IsDebuggerPresent()) return true;
    HANDLE parent = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, parent_pid);
    if (parent) {
        BOOL present = FALSE;
        if (CheckRemoteDebuggerPresent(parent, &present) && present) {
            CloseHandle(parent);
            return true;
        }
        CloseHandle(parent);
    }
    return false;
}

static bool verify_hmac(const unsigned char* data, size_t size,
                        const std::vector<unsigned char>& key,
                        const unsigned char* expected) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                    BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        return false;
    }
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;
    if (BCryptCreateHash(alg, &hash, nullptr, 0,
                         const_cast<PUCHAR>(key.data()),
                         static_cast<ULONG>(key.size()), 0) == 0) {
        unsigned char digest[32] = {};
        if (BCryptHashData(hash, const_cast<PUCHAR>(data),
                           static_cast<ULONG>(size), 0) == 0 &&
            BCryptFinishHash(hash, digest, sizeof(digest), 0) == 0) {
            unsigned char diff = 0;
            for (size_t i = 0; i < sizeof(digest); ++i) diff |= digest[i] ^ expected[i];
            ok = diff == 0;
        }
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static bool decrypt_aes(const std::vector<unsigned char>& key,
                        const unsigned char* iv,
                        const unsigned char* ciphertext, size_t cipher_length,
                        std::vector<unsigned char>& plaintext) {
    if (cipher_length == 0 || cipher_length % 16 != 0) return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return false;
    bool ok = false;
    if (BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                          reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_CBC)),
                          sizeof(BCRYPT_CHAIN_MODE_CBC), 0) == 0) {
        BCRYPT_KEY_HANDLE key_handle = nullptr;
        if (BCryptGenerateSymmetricKey(alg, &key_handle, nullptr, 0,
                                       const_cast<PUCHAR>(key.data()),
                                       static_cast<ULONG>(key.size()), 0) == 0) {
            plaintext.resize(cipher_length);
            ULONG written = 0;
            if (BCryptDecrypt(key_handle, const_cast<PUCHAR>(ciphertext),
                              static_cast<ULONG>(cipher_length), nullptr,
                              const_cast<PUCHAR>(iv), 16,
                              plaintext.data(), static_cast<ULONG>(plaintext.size()),
                              &written, 0) == 0 && written > 0) {
                plaintext.resize(written);
                const unsigned char pad = plaintext.back();
                if (pad >= 1 && pad <= 16 && pad <= written) {
                    bool valid = true;
                    for (size_t i = plaintext.size() - pad; i < plaintext.size(); ++i) {
                        if (plaintext[i] != pad) { valid = false; break; }
                    }
                    if (valid) {
                        plaintext.resize(plaintext.size() - pad);
                        ok = true;
                    }
                }
            }
            BCryptDestroyKey(key_handle);
        }
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 5) return 2;
    const DWORD parent_pid = static_cast<DWORD>(_wtoi(argv[4]));
    if (debugger_present(parent_pid)) return 42;
    if (std::wcscmp(argv[1], L"decrypt") != 0) return 2;

    const std::vector<unsigned char> data = read_file(argv[2]);
    if (data.size() < 8 + 16 + 4 + 32) return 3;
    if (std::memcmp(data.data(), MAGIC, 8) != 0) return 4;
    const unsigned char* iv = data.data() + 8;
    const unsigned int cipher_length =
        static_cast<unsigned int>(data[24]) |
        (static_cast<unsigned int>(data[25]) << 8) |
        (static_cast<unsigned int>(data[26]) << 16) |
        (static_cast<unsigned int>(data[27]) << 24);
    const size_t mac_offset = 8 + 16 + 4 + static_cast<size_t>(cipher_length);
    if (mac_offset + 32 != data.size()) return 5;

    std::vector<unsigned char> key;
    if (!decode_hex(KEY_HEX, key) || key.size() != 32) return 6;
    if (!verify_hmac(data.data(), mac_offset, key, data.data() + mac_offset)) return 7;

    std::vector<unsigned char> plaintext;
    if (!decrypt_aes(key, iv, data.data() + 28, cipher_length, plaintext)) return 8;
    if (!write_file(argv[3], plaintext.data(), plaintext.size())) return 9;
    return 0;
}
