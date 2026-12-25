// language: C++, file: decrypt_payload.cpp — abre payload.bin para inspecao
#include <cstdint>
#include <cstdio>
#include <vector>

#include "payload_key.h"

int main(int argc, char** argv) {
    if (argc < 3) { std::printf("uso: decrypt_payload <payload.bin> <saida.dll>\n"); return 1; }
    std::FILE* in = std::fopen(argv[1], "rb");
    if (!in) return 2;
    std::fseek(in, 0, SEEK_END);
    const long tam = std::ftell(in);
    std::fseek(in, 0, SEEK_SET);
    std::vector<unsigned char> dados(static_cast<size_t>(tam));
    if (std::fread(dados.data(), 1, dados.size(), in) != dados.size()) return 3;
    std::fclose(in);

    std::uint64_t state = kPayloadStream;
    for (size_t i = 0; i < dados.size(); ++i) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        unsigned char mask = static_cast<unsigned char>((state >> 13) ^ kPayloadKey[i & 31]);
        mask = static_cast<unsigned char>((mask << 3) | (mask >> 5));
        dados[i] = static_cast<unsigned char>(dados[i] ^ mask ^ static_cast<unsigned char>(i * 31));
    }
    std::FILE* out = std::fopen(argv[2], "wb");
    if (!out) return 4;
    std::fwrite(dados.data(), 1, dados.size(), out);
    std::fclose(out);
    std::printf("{\"bytes\":%zu,\"mz\":%s}\n", dados.size(),
                (dados.size() > 2 && dados[0] == 'M' && dados[1] == 'Z') ? "true" : "false");
    return 0;
}
