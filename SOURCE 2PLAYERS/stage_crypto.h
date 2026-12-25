// language: C++, file: stage_crypto.h, target: Windows x64 / MinGW g++ 16.2
// AES-256-CTR sem tabelas coladas e sem dependencia de biblioteca. Usado pelo
// payload_pack (cifra) e pelo loader (decifra em memoria). CTR e simetrico:
// a mesma funcao cifra e decifra.
#ifndef STAGE_CRYPTO_H
#define STAGE_CRYPTO_H

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace stage_crypto {

struct tables_t {
    unsigned char sbox[256];
    bool ready;
};

inline unsigned char xtime(unsigned char v) {
    return static_cast<unsigned char>((v << 1) ^ ((v & 0x80) ? 0x1B : 0));
}

inline unsigned char gf_mul(unsigned char a, unsigned char b) {
    unsigned char r = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1) r ^= a;
        a = xtime(a);
        b = static_cast<unsigned char>(b >> 1);
    }
    return r;
}

inline unsigned char rotl8(unsigned char x, int n) {
    return static_cast<unsigned char>((x << n) | (x >> (8 - n)));
}

inline tables_t& tables() {
    static tables_t t = {};
    if (t.ready) return t;
    for (int a = 0; a < 256; ++a) {
        unsigned char acc = 1;
        unsigned char base = static_cast<unsigned char>(a);
        int e = 254;
        while (e > 0) {
            if (e & 1) acc = gf_mul(acc, base);
            base = gf_mul(base, base);
            e >>= 1;
        }
        const unsigned char inv = (a == 0) ? 0 : acc;
        t.sbox[a] = static_cast<unsigned char>(
            inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^
            rotl8(inv, 4) ^ 0x63);
    }
    t.ready = true;
    return t;
}

// AES-256: 60 palavras, 14 rodadas.
inline void expand_key(const unsigned char key[32], unsigned char rk[240],
                       const tables_t& t) {
    std::memcpy(rk, key, 32);
    unsigned char rcon = 1;
    for (int i = 8; i < 60; ++i) {
        unsigned char temp[4] = {rk[(i - 1) * 4], rk[(i - 1) * 4 + 1],
                                 rk[(i - 1) * 4 + 2], rk[(i - 1) * 4 + 3]};
        if (i % 8 == 0) {
            const unsigned char first = temp[0];
            temp[0] = static_cast<unsigned char>(t.sbox[temp[1]] ^ rcon);
            temp[1] = t.sbox[temp[2]];
            temp[2] = t.sbox[temp[3]];
            temp[3] = t.sbox[first];
            rcon = xtime(rcon);
        } else if (i % 8 == 4) {
            for (int j = 0; j < 4; ++j) temp[j] = t.sbox[temp[j]];
        }
        for (int j = 0; j < 4; ++j) {
            rk[i * 4 + j] = static_cast<unsigned char>(rk[(i - 8) * 4 + j] ^ temp[j]);
        }
    }
}

// Estados em column-major: s[r + 4*c].
inline void encrypt_block(unsigned char s[16], const unsigned char rk[240],
                          const tables_t& t) {
    for (int i = 0; i < 16; ++i) s[i] ^= rk[i];
    for (int round = 1; round < 14; ++round) {
        unsigned char tmp[16];
        for (int r = 0; r < 4; ++r) {
            for (int c = 0; c < 4; ++c) {
                tmp[r + 4 * c] = t.sbox[s[r + 4 * ((c + r) & 3)]];
            }
        }
        for (int c = 0; c < 4; ++c) {
            const unsigned char a0 = tmp[4 * c];
            const unsigned char a1 = tmp[4 * c + 1];
            const unsigned char a2 = tmp[4 * c + 2];
            const unsigned char a3 = tmp[4 * c + 3];
            const unsigned char x = static_cast<unsigned char>(a0 ^ a1 ^ a2 ^ a3);
            s[4 * c] = static_cast<unsigned char>(a0 ^ x ^ xtime(static_cast<unsigned char>(a0 ^ a1)));
            s[4 * c + 1] = static_cast<unsigned char>(a1 ^ x ^ xtime(static_cast<unsigned char>(a1 ^ a2)));
            s[4 * c + 2] = static_cast<unsigned char>(a2 ^ x ^ xtime(static_cast<unsigned char>(a2 ^ a3)));
            s[4 * c + 3] = static_cast<unsigned char>(a3 ^ x ^ xtime(static_cast<unsigned char>(a3 ^ a0)));
        }
        for (int i = 0; i < 16; ++i) s[i] ^= rk[round * 16 + i];
    }
    unsigned char tmp[16];
    for (int r = 0; r < 4; ++r) {
        for (int c = 0; c < 4; ++c) {
            tmp[r + 4 * c] = t.sbox[s[r + 4 * ((c + r) & 3)]];
        }
    }
    for (int i = 0; i < 16; ++i) s[i] = static_cast<unsigned char>(tmp[i] ^ rk[14 * 16 + i]);
}

// counter = bloco inicial de 16 bytes. Incremento big-endian de 128 bits.
inline void aes256_ctr(unsigned char* data, size_t length,
                       const unsigned char key[32],
                       const unsigned char counter[16]) {
    if (!data || !length) return;
    const tables_t& t = tables();
    unsigned char rk[240];
    expand_key(key, rk, t);
    unsigned char ctr[16];
    std::memcpy(ctr, counter, 16);
    size_t pos = 0;
    while (pos < length) {
        unsigned char block[16];
        std::memcpy(block, ctr, 16);
        encrypt_block(block, rk, t);
        const size_t take = (length - pos < 16) ? (length - pos) : 16;
        for (size_t i = 0; i < take; ++i) data[pos + i] ^= block[i];
        for (int i = 15; i >= 0; --i) {
            ctr[i] = static_cast<unsigned char>(ctr[i] + 1);
            if (ctr[i] != 0) break;
        }
        pos += take;
    }
}

}  // namespace stage_crypto

#endif  // STAGE_CRYPTO_H
