#pragma once
// Literais de credencial cifrados em tempo de compilacao (XOR) e decriptados
// em runtime. O binario nao deve conter a string em claro; a verificacao e a
// busca binaria por literal no EXE e no blob do agente.
// O #ifdef __cplusplus e obrigatorio: o loader do agente compila .S com a
// mesma -include; o preprocessador do assembler nao tem <string>.
#ifdef __cplusplus

#include <string>
#include <cstddef>
#include <cstdint>

namespace obf {

template <std::size_t N, std::uint8_t K>
struct CStr {
    char d[N];
    constexpr CStr(const char (&s)[N]) {
        for (std::size_t i = 0; i < N; ++i) {
            d[i] = static_cast<char>(static_cast<unsigned char>(s[i]) ^ K);
        }
    }
    std::string dec() const {
        std::string t(N > 0 ? N - 1 : 0, '\0');
        for (std::size_t i = 0; i + 1 < N; ++i) {
            t[i] = static_cast<char>(static_cast<unsigned char>(d[i]) ^ K);
        }
        return t;
    }
};

template <std::size_t N, std::uint8_t K>
struct WStr {
    wchar_t d[N];
    constexpr WStr(const wchar_t (&s)[N]) {
        for (std::size_t i = 0; i < N; ++i) {
            d[i] = static_cast<wchar_t>(
                static_cast<unsigned short>(s[i]) ^ static_cast<unsigned short>(K));
        }
    }
    std::wstring dec() const {
        std::wstring t(N > 0 ? N - 1 : 0, L'\0');
        for (std::size_t i = 0; i + 1 < N; ++i) {
            t[i] = static_cast<wchar_t>(
                static_cast<unsigned short>(d[i]) ^ static_cast<unsigned short>(K));
        }
        return t;
    }
};

} // namespace obf

#define XOBF(s) ([]() -> const char* { \
    static constexpr obf::CStr<sizeof(s), 0x5A> e(s); \
    static std::string v = e.dec(); \
    return v.c_str(); \
}())
#define XOBFW(s) ([]() -> const wchar_t* { \
    static constexpr obf::WStr<sizeof(s) / sizeof(wchar_t), 0x5A> e(s); \
    static std::wstring v = e.dec(); \
    return v.c_str(); \
}())

// Os fontes antigos podem ter OBF/OBFW de rodadas anteriores. Mantem a
// compatibilidade sem tocar no OBF do obfuscate.h do projeto (que e incluido
// depois e redefine OBF; o compilador avisa, mas o macro do projeto prevalece).
#ifndef OBF
#define OBF XOBF
#endif
#ifndef OBFW
#define OBFW XOBFW
#endif

#endif // __cplusplus
