// language: C++, file: obfuscate.h
// Strings cifradas em tempo de compilacao. O literal nao aparece no binario:
// o array em .rdata ja sai cifrado e so e decifrado quando a funcao roda.
//
// Defeats: varredura estatica por string (strings.exe, YARA, IOC de topico).
// Catches: breakpoint na funcao que decifra, dump de memoria em runtime.

#ifndef OBFUSCATE_H
#define OBFUSCATE_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace obf {

constexpr unsigned char key_at(std::size_t index) {
    return static_cast<unsigned char>((index * 167u + 0x5Au) & 0xFFu);
}

template <std::size_t N>
struct text {
    char data[N]{};

    constexpr explicit text(const char (&source)[N]) {
        for (std::size_t i = 0; i < N; ++i) {
            data[i] = static_cast<char>(source[i] ^ key_at(i));
        }
    }

    std::string get() const {
        std::string out;
        out.resize(N - 1);
        for (std::size_t i = 0; i + 1 < N; ++i) {
            out[i] = static_cast<char>(data[i] ^ key_at(i));
        }
        return out;
    }
};

template <std::size_t N>
struct wide_text {
    wchar_t data[N]{};

    constexpr explicit wide_text(const wchar_t (&source)[N]) {
        for (std::size_t i = 0; i < N; ++i) {
            data[i] = static_cast<wchar_t>(source[i] ^
                                           static_cast<wchar_t>(key_at(i)));
        }
    }

    std::wstring get() const {
        std::wstring out;
        out.resize(N - 1);
        for (std::size_t i = 0; i + 1 < N; ++i) {
            out[i] = static_cast<wchar_t>(data[i] ^ static_cast<wchar_t>(key_at(i)));
        }
        return out;
    }
};

}  // namespace obf

// Uso:  std::string nome = OBF("svchost.exe");
//       std::wstring caminho = OBW(L"Microsoft\\Windows");
#define OBF(literal) (::obf::text<sizeof(literal)>(literal).get())
#define OBW(literal) (::obf::wide_text<(sizeof(literal) / sizeof(wchar_t))>(literal).get())

#endif
