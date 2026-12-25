#include "../crypto.h"

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<BYTE> from_hex(const std::string& text) {
    std::vector<BYTE> result;
    if (text.size() % 2 != 0) return result;
    result.reserve(text.size() / 2);
    for (size_t i = 0; i < text.size(); i += 2) {
        const auto digit = [](char ch) -> int {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
            if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
            return -1;
        };
        const int high = digit(text[i]);
        const int low = digit(text[i + 1]);
        if (high < 0 || low < 0) return {};
        result.push_back(static_cast<BYTE>((high << 4) | low));
    }
    return result;
}

bool expect(bool condition, const char* message) {
    if (condition) return true;
    std::cerr << "FAIL: " << message << "\n";
    return false;
}

}  // namespace

int main() {
    const std::vector<BYTE> key = from_hex(
        "feffe9928665731c6d6a8f9467308308");
    const std::vector<BYTE> nonce =
        from_hex("cafebabefacedbaddecaf888");
    const std::vector<BYTE> ciphertext = from_hex(
        "42831ec2217774244b7221b784d0d49c"
        "e3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa05"
        "1ba30b396a0aac973d58e091473f5985");
    const std::vector<BYTE> tag =
        from_hex("4d5c2af327cd64a62cf35abd2ba6fab4");
    const std::vector<BYTE> expected = from_hex(
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b391aafd255");

    bool ok = true;
    std::vector<BYTE> plain;
    ok &= expect(aes_gcm_decrypt(key, nonce, ciphertext, tag, plain),
                 "NIST vector should decrypt");
    ok &= expect(plain == expected, "NIST plaintext must match");

    std::vector<BYTE> tampered_tag = tag;
    tampered_tag.back() ^= 0x01;
    plain.clear();
    ok &= expect(!aes_gcm_decrypt(key, nonce, ciphertext, tampered_tag, plain),
                 "tampered authentication tag must fail");
    ok &= expect(plain.empty(), "failed decrypt must not return plaintext");

    wchar_t temp_path[MAX_PATH] = {};
    if (GetTempPathW(MAX_PATH, temp_path)) {
        const std::wstring temp_file =
            std::wstring(temp_path) + L"grabber_sha256_test.tmp";
        HANDLE file = CreateFileW(temp_file.c_str(), GENERIC_WRITE, 0, nullptr,
                                  CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                                  nullptr);
        if (file != INVALID_HANDLE_VALUE) {
            const char content[] = "abc";
            DWORD written = 0;
            WriteFile(file, content, 3, &written, nullptr);
            CloseHandle(file);
            ok &= expect(
                sha256_file(temp_file) ==
                    "BA7816BF8F01CFEA414140DE5DAE2223"
                    "B00361A396177A9CB410FF61F20015AD",
                "SHA-256 fixture must match");
            DeleteFileW(temp_file.c_str());
        } else {
            ok = false;
        }
    } else {
        ok = false;
    }

    if (ok) std::cout << "crypto_gcm_test: PASS\n";
    return ok ? 0 : 1;
}
