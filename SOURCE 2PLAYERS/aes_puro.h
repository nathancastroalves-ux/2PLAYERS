// language: C++, file: aes_puro.h
// AES-256 puro, sem dependencia de biblioteca.
//
// Existe porque o BCrypt produziu um bloco 2 que nao corresponde a nenhuma
// variante calculada em .NET (11 hipoteses eliminadas nas rodadas 30-33).
// Com a primitiva aqui, o IGE do tdata fica comparavel bloco a bloco.
//
// S-box gerada em runtime (inversa em GF(2^8) + transformacao afim), evitando
// 512 bytes de tabela colada a mao e o risco de erro de digitacao.

#ifndef AES_PURO_H
#define AES_PURO_H

#include <cstdint>
#include <cstring>
#include <vector>

namespace aes_puro {

struct estado {
    unsigned char sbox[256];
    unsigned char inv_sbox[256];
    bool pronto;
};

inline unsigned char gf_mul(unsigned char a, unsigned char b) {
    unsigned char resultado = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1) resultado ^= a;
        const unsigned char alto = static_cast<unsigned char>(a & 0x80);
        a = static_cast<unsigned char>(a << 1);
        if (alto) a ^= 0x1B;
        b = static_cast<unsigned char>(b >> 1);
    }
    return resultado;
}

inline unsigned char rotl8(unsigned char x, int n) {
    return static_cast<unsigned char>((x << n) | (x >> (8 - n)));
}

inline estado& tabelas() {
    static estado e = {};
    if (e.pronto) return e;
    // inversa multiplicativa em GF(2^8): a^254
    unsigned char inversa[256] = {};
    for (int a = 1; a < 256; ++a) {
        unsigned char acc = 1;
        unsigned char base = static_cast<unsigned char>(a);
        int expoente = 254;
        while (expoente > 0) {
            if (expoente & 1) acc = gf_mul(acc, base);
            base = gf_mul(base, base);
            expoente >>= 1;
        }
        inversa[a] = acc;
    }
    inversa[0] = 0;
    for (int a = 0; a < 256; ++a) {
        const unsigned char b = inversa[a];
        e.sbox[a] = static_cast<unsigned char>(b ^ rotl8(b, 1) ^ rotl8(b, 2) ^
                                               rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63);
    }
    for (int a = 0; a < 256; ++a) e.inv_sbox[e.sbox[a]] = static_cast<unsigned char>(a);
    e.pronto = true;
    return e;
}

// AES-256: Nk = 8 palavras, Nr = 14 rodadas, 60 palavras de chave
struct chave {
    unsigned char w[240] = {};
    int rodadas = 14;
};

inline void expandir(const std::vector<unsigned char>& key, chave& k) {
    const estado& t = tabelas();
    k.rodadas = 14;
    std::memcpy(k.w, key.data(), 32);
    unsigned char rcon = 1;
    for (int i = 8; i < 60; ++i) {
        unsigned char temp[4];
        std::memcpy(temp, k.w + (i - 1) * 4, 4);
        if (i % 8 == 0) {
            // RotWord + SubWord + Rcon
            const unsigned char primeiro = temp[0];
            temp[0] = static_cast<unsigned char>(t.sbox[temp[1]] ^ rcon);
            temp[1] = t.sbox[temp[2]];
            temp[2] = t.sbox[temp[3]];
            temp[3] = t.sbox[primeiro];
            rcon = static_cast<unsigned char>(rcon << 1);
        } else if (i % 8 == 4) {
            for (int j = 0; j < 4; ++j) temp[j] = t.sbox[temp[j]];
        }
        for (int j = 0; j < 4; ++j) k.w[i * 4 + j] = static_cast<unsigned char>(
            k.w[(i - 8) * 4 + j] ^ temp[j]);
    }
}

inline void add_round_key(unsigned char* s, const chave& k, int rodada) {
    for (int i = 0; i < 16; ++i) s[i] ^= k.w[rodada * 16 + i];
}

inline void sub_bytes(unsigned char* s, const estado& t) {
    for (int i = 0; i < 16; ++i) s[i] = t.sbox[s[i]];
}

inline void inv_sub_bytes(unsigned char* s, const estado& t) {
    for (int i = 0; i < 16; ++i) s[i] = t.inv_sbox[s[i]];
}

inline void shift_rows(unsigned char* s) {
    unsigned char c[16];
    std::memcpy(c, s, 16);
    // coluna-major: s[r + 4*c]
    for (int r = 1; r < 4; ++r)
        for (int col = 0; col < 4; ++col)
            s[r + 4 * col] = c[r + 4 * ((col + r) % 4)];
}

inline void inv_shift_rows(unsigned char* s) {
    unsigned char c[16];
    std::memcpy(c, s, 16);
    for (int r = 1; r < 4; ++r)
        for (int col = 0; col < 4; ++col)
            s[r + 4 * ((col + r) % 4)] = c[r + 4 * col];
}

inline void mix_columns(unsigned char* s) {
    for (int col = 0; col < 4; ++col) {
        unsigned char* c = s + col * 4;
        const unsigned char a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
        c[0] = static_cast<unsigned char>(gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3);
        c[1] = static_cast<unsigned char>(a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3);
        c[2] = static_cast<unsigned char>(a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3));
        c[3] = static_cast<unsigned char>(gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2));
    }
}

inline void inv_mix_columns(unsigned char* s) {
    for (int col = 0; col < 4; ++col) {
        unsigned char* c = s + col * 4;
        const unsigned char a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
        c[0] = static_cast<unsigned char>(gf_mul(a0, 14) ^ gf_mul(a1, 11) ^
                                          gf_mul(a2, 13) ^ gf_mul(a3, 9));
        c[1] = static_cast<unsigned char>(gf_mul(a0, 9) ^ gf_mul(a1, 14) ^
                                          gf_mul(a2, 11) ^ gf_mul(a3, 13));
        c[2] = static_cast<unsigned char>(gf_mul(a0, 13) ^ gf_mul(a1, 9) ^
                                          gf_mul(a2, 14) ^ gf_mul(a3, 11));
        c[3] = static_cast<unsigned char>(gf_mul(a0, 11) ^ gf_mul(a1, 13) ^
                                          gf_mul(a2, 9) ^ gf_mul(a3, 14));
    }
}

inline void cifrar_bloco(const chave& k, const unsigned char* entrada,
                         unsigned char* saida) {
    const estado& t = tabelas();
    unsigned char s[16];
    std::memcpy(s, entrada, 16);
    add_round_key(s, k, 0);
    for (int rodada = 1; rodada < k.rodadas; ++rodada) {
        sub_bytes(s, t);
        shift_rows(s);
        mix_columns(s);
        add_round_key(s, k, rodada);
    }
    sub_bytes(s, t);
    shift_rows(s);
    add_round_key(s, k, k.rodadas);
    std::memcpy(saida, s, 16);
}

inline void decifrar_bloco(const chave& k, const unsigned char* entrada,
                           unsigned char* saida) {
    const estado& t = tabelas();
    unsigned char s[16];
    std::memcpy(s, entrada, 16);
    add_round_key(s, k, k.rodadas);
    for (int rodada = k.rodadas - 1; rodada > 0; --rodada) {
        inv_shift_rows(s);
        inv_sub_bytes(s, t);
        add_round_key(s, k, rodada);
        inv_mix_columns(s);
    }
    inv_shift_rows(s);
    inv_sub_bytes(s, t);
    add_round_key(s, k, 0);
    std::memcpy(saida, s, 16);
}

}  // namespace aes_puro

#endif
