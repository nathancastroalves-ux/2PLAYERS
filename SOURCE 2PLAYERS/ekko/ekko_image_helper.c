// language: C, file: ekko_image_helper.c, target: Windows x64, GCC 16 (-O2)
// Mascara para a IMAGEM REAL de um modulo carregado. A thread principal fica
// bloqueada no kernel (WaitForSingleObject); esta rotina roda de um blob fora
// do modulo, espera o evento de pronto, dorme 120 ms para garantir que a main
// entrou no kernel, cifra a imagem, aplica PAGE_READONLY, mede, espera o timer
// e restaura tudo.
typedef unsigned long long u64;
typedef unsigned long u32;

typedef struct EkkoImageParams {
    unsigned char* region;
    u64 len;
    unsigned char key;
    void* (*vprotect)(void*, u64, u32, u32*);
    u32 (*wait_for)(void*, u32);
    int (*set_event)(void*);
    void (*sleep_fn)(u32);
    void* ev_ready;
    void* ev_masked;
    void* ev_done;
    void* timer;
    u32 ms;
    u32 protect_before;
    u32 protect_during;
    volatile u64 mz;
    volatile u64 pe;
    volatile u64 strings;
    u64 mz_after;
    u64 pe_after;
    u64 strings_after;
    const unsigned char* needles[8];
    u32 needle_lens[8];
    u32 n_needles;
} EkkoImageParams;

static __attribute__((always_inline)) inline u32 scan_mz(const unsigned char* p, u64 n) {
    return (n >= 2 && p[0] == 0x4D && p[1] == 0x5A) ? 1u : 0u;
}

static __attribute__((always_inline)) inline u32 scan_pe(const unsigned char* p, u64 n) {
    if (n < 0x40) return 0;
    u32 off = 0;
    for (int i = 0; i < 4; ++i) off |= (u32)p[0x3C + i] << (8 * i);
    if ((u64)off + 4 > n) return 0;
    return (p[off] == 'P' && p[off + 1] == 'E' && p[off + 2] == 0 && p[off + 3] == 0)
               ? 1u : 0u;
}

static __attribute__((always_inline)) inline u32 scan_needle(const unsigned char* p,
                                                             u64 n,
                                                             const unsigned char* ag,
                                                             u32 len) {
    u32 total = 0;
    if (!ag || !len || len > 64) return 0;
    for (u64 i = 0; i + len <= n; ++i) {
        u32 k = 0;
        for (; k < len; ++k) {
            if (p[i + k] != ag[k]) break;
        }
        if (k == len) ++total;
    }
    return total;
}

__declspec(dllexport) __attribute__((section(".ekko"))) void ekko_image_stub(
    EkkoImageParams* p) {
    // 0. espera a main entrar no kernel (evento + 120 ms de folga)
    p->wait_for(p->ev_ready, 0xFFFFFFFFu);
    p->sleep_fn(120);

    // 1. devolve escrita para poder cifrar (imagem e RX/RO)
    u32 velho = 0;
    p->vprotect(p->region, p->len, 0x04 /* PAGE_READWRITE */, &velho);
    p->protect_before = velho;

    // 2. cifra a imagem
    for (u64 i = 0; i < p->len; ++i) p->region[i] ^= p->key;

    // 3. paginas nao-executaveis no sono
    u32 ro = 0;
    p->vprotect(p->region, p->len, 0x02 /* PAGE_READONLY */, &ro);
    p->protect_during = 0x02;

    // 3. scanner dentro da janela
    p->mz = scan_mz(p->region, p->len);
    p->pe = scan_pe(p->region, p->len);
    u64 achados = 0;
    for (u32 n = 0; n < p->n_needles && n < 8; ++n) {
        achados += scan_needle(p->region, p->len, p->needles[n], p->needle_lens[n]);
    }
    p->strings = achados;
    p->set_event(p->ev_masked);

    // 4. sono no timer do kernel
    p->wait_for(p->timer, 0xFFFFFFFFu);

    // 5. segunda medida
    p->mz_after = scan_mz(p->region, p->len);
    p->pe_after = scan_pe(p->region, p->len);
    achados = 0;
    for (u32 n = 0; n < p->n_needles && n < 8; ++n) {
        achados += scan_needle(p->region, p->len, p->needles[n], p->needle_lens[n]);
    }
    p->strings_after = achados;

    // 6. devolve escrita, decifra, restaura a protecao original
    u32 devolveu = 0;
    p->vprotect(p->region, p->len, 0x04 /* PAGE_READWRITE */, &devolveu);
    for (u64 i = 0; i < p->len; ++i) p->region[i] ^= p->key;
    u32 restaurada = 0;
    p->vprotect(p->region, p->len, p->protect_before, &restaurada);
    p->set_event(p->ev_done);
}
