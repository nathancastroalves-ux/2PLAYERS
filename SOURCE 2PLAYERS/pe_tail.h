// language: C++, file: pe_tail.h, target: Windows x64
// Localiza o rodape de config (config xor + 12 bytes) mesmo depois que o
// binario recebeu assinatura Authenticode: o certificado e anexado depois do
// arquivo original, entao o rodape deixa de ser os ultimos bytes do arquivo.
// Acha o offset da tabela de certificado (DataDirectory[SECURITY]) e procura a
// magic do rodape logo antes dela, tolerando o alinhamento do assinador.
#ifndef PE_TAIL_H
#define PE_TAIL_H

#include <windows.h>

#include <cstdint>
#include <cstring>

namespace pe_tail {

inline constexpr unsigned char kMagic[8] = {0x8E, 0x31, 0xC7, 0x52,
                                            0x0B, 0xA4, 0x6F, 0xD9};

inline bool read_at(HANDLE file, unsigned long long offset, void* buffer, DWORD size) {
    LARGE_INTEGER pos = {};
    pos.QuadPart = static_cast<LONGLONG>(offset);
    DWORD got = 0;
    return SetFilePointerEx(file, pos, nullptr, FILE_BEGIN) &&
           ReadFile(file, buffer, size, &got, nullptr) && got == size;
}

// Devolve o offset do inicio do rodape (o campo length). O arquivo pode estar
// assinado: nesse caso o rodape fica antes da tabela de certificado.
inline bool find_footer(HANDLE file, unsigned long long file_size,
                        unsigned long long& footer_offset) {
    if (file_size < 64) return false;
    unsigned char dos[64] = {};
    if (!read_at(file, 0, dos, sizeof(dos))) return false;
    if (dos[0] != 'M' || dos[1] != 'Z') return false;
    std::uint32_t lfanew = 0;
    std::memcpy(&lfanew, dos + 0x3c, sizeof(lfanew));
    if (lfanew < 64 || static_cast<unsigned long long>(lfanew) + sizeof(IMAGE_NT_HEADERS64) >
                           file_size) {
        return false;
    }
    IMAGE_NT_HEADERS64 nt = {};
    if (!read_at(file, lfanew, &nt, sizeof(nt))) return false;
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    unsigned long long scan_end = file_size;
    const auto& sec = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
    if (sec.VirtualAddress && sec.Size &&
        static_cast<unsigned long long>(sec.VirtualAddress) < scan_end) {
        scan_end = sec.VirtualAddress;
    }
    if (scan_end < 12) return false;
    const unsigned long long window = scan_end < 256 ? scan_end : 256;
    unsigned char buf[256] = {};
    const unsigned long long start = scan_end - window;
    if (!read_at(file, start, buf, static_cast<DWORD>(window))) return false;
    for (int i = static_cast<int>(window) - 8; i >= 0; --i) {
        if (std::memcmp(buf + i, kMagic, 8) != 0) continue;
        // layout: [length u32][magic u64]; o magic comeca em footer+4
        if (i < 4) continue;
        const unsigned long long candidate = start + static_cast<unsigned long long>(i) - 4;
        if (candidate < 4) continue;
        unsigned char lenbuf[4] = {};
        if (!read_at(file, candidate, lenbuf, sizeof(lenbuf))) continue;
        const unsigned int length = static_cast<unsigned int>(lenbuf[0]) |
                                    (static_cast<unsigned int>(lenbuf[1]) << 8) |
                                    (static_cast<unsigned int>(lenbuf[2]) << 16) |
                                    (static_cast<unsigned int>(lenbuf[3]) << 24);
        if (length == 0 || length > 8192 || candidate < length) continue;
        footer_offset = candidate;
        return true;
    }
    return false;
}

}  // namespace pe_tail

#endif
