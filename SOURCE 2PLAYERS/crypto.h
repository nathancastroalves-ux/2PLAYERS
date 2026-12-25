#ifndef CRYPTO_H
#define CRYPTO_H

#include <windows.h>
#include <string>
#include <vector>

bool dpapi_decrypt(const std::vector<BYTE>& in, std::vector<BYTE>& out);
std::vector<BYTE> b64_decode(const std::string& s);
std::string b64_encode(const std::vector<BYTE>& bytes);
bool aes_gcm_decrypt(const std::vector<BYTE>& key,
                     const std::vector<BYTE>& nonce,
                     const std::vector<BYTE>& ct,
                     const std::vector<BYTE>& tag,
                     std::vector<BYTE>& plain);
std::string sha256_file(const std::wstring& path);
// HMAC-SHA256 em hex, para assinar o heartbeat do implant.
std::string hmac_sha256_hex(const std::vector<BYTE>& key, const std::string& message);
std::vector<BYTE> hex_decode(const std::string& text);

#endif
