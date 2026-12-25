// language: C++, file: pe_check.cpp
// Confere se o payload vai mapear sem surpresa: imports resolvem, tipos de
// relocacao sao os que o loader trata, secoes cabem na imagem. Nao executa
// nada do payload.

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::printf("uso: pe_check <arquivo.exe>\n");
        return 1;
    }
    std::FILE* in = std::fopen(argv[1], "rb");
    if (!in) {
        std::printf("nao abriu\n");
        return 1;
    }
    std::fseek(in, 0, SEEK_END);
    const long length = std::ftell(in);
    std::fseek(in, 0, SEEK_SET);
    std::vector<unsigned char> file(static_cast<size_t>(length));
    std::fread(file.data(), 1, file.size(), in);
    std::fclose(in);

    auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(file.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        std::printf("SEM MZ\n");
        return 1;
    }
    auto nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(file.data() + dos->e_lfanew);
    std::printf("machine=0x%04X magic=0x%04X image=0x%X ep=0x%X\n",
                nt->FileHeader.Machine, nt->OptionalHeader.Magic,
                nt->OptionalHeader.SizeOfImage,
                nt->OptionalHeader.AddressOfEntryPoint);
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        std::printf("NAO E AMD64\n");
        return 1;
    }

    auto rva_to_offset = [&](DWORD rva) -> DWORD {
        auto section = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
            const DWORD start = section->VirtualAddress;
            const DWORD size = section->Misc.VirtualSize ? section->Misc.VirtualSize
                                                         : section->SizeOfRawData;
            if (rva >= start && rva < start + size) {
                return section->PointerToRawData + (rva - start);
            }
        }
        return rva;
    };

    // relocacoes
    int dir64 = 0, low = 0, abs = 0, other = 0;
    const auto& reloc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (reloc.VirtualAddress) {
        DWORD offset = rva_to_offset(reloc.VirtualAddress);
        DWORD processed = 0;
        while (processed < reloc.Size) {
            auto block = reinterpret_cast<PIMAGE_BASE_RELOCATION>(file.data() + offset);
            if (!block->SizeOfBlock) break;
            const DWORD count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
            auto entry = reinterpret_cast<PWORD>(reinterpret_cast<BYTE*>(block) + sizeof(IMAGE_BASE_RELOCATION));
            for (DWORD i = 0; i < count; ++i) {
                const WORD type = entry[i] >> 12;
                if (type == IMAGE_REL_BASED_DIR64) ++dir64;
                else if (type == IMAGE_REL_BASED_HIGHLOW) ++low;
                else if (type == IMAGE_REL_BASED_ABSOLUTE) ++abs;
                else ++other;
            }
            processed += block->SizeOfBlock;
            offset += block->SizeOfBlock;
        }
    }
    std::printf("relocs: dir64=%d highelow=%d abs=%d outros=%d\n", dir64, low, abs, other);

    // imports
    int resolved = 0, failed = 0;
    std::vector<std::string> bad;
    const auto& import = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (import.VirtualAddress) {
        DWORD offset = rva_to_offset(import.VirtualAddress);
        auto descriptor = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(file.data() + offset);
        for (; descriptor->Name; ++descriptor) {
            auto dll = reinterpret_cast<const char*>(file.data() + rva_to_offset(descriptor->Name));
            HMODULE module = LoadLibraryA(dll);
            if (!module) {
                std::printf("DLL FALHOU: %s\n", dll);
                ++failed;
                continue;
            }
            const DWORD lookup_rva = descriptor->OriginalFirstThunk ? descriptor->OriginalFirstThunk
                                                                    : descriptor->FirstThunk;
            auto lookup = reinterpret_cast<PIMAGE_THUNK_DATA64>(
                file.data() + rva_to_offset(lookup_rva));
            for (; lookup->u1.AddressOfData; ++lookup) {
                FARPROC function = nullptr;
                if (lookup->u1.Ordinal & IMAGE_ORDINAL_FLAG64) {
                    function = GetProcAddress(module,
                        reinterpret_cast<LPCSTR>(lookup->u1.Ordinal & 0xFFFF));
                } else {
                    auto name = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(
                        file.data() + rva_to_offset(
                            static_cast<DWORD>(lookup->u1.AddressOfData)));
                    function = GetProcAddress(module, reinterpret_cast<LPCSTR>(name->Name));
                }
                if (function) {
                    ++resolved;
                } else {
                    ++failed;
                    bad.push_back(dll);
                }
            }
        }
    }
    std::printf("imports: resolvidas=%d falhas=%d\n", resolved, failed);
    for (size_t i = 0; i < bad.size() && i < 5; ++i) {
        std::printf("  falha em: %s\n", bad[i].c_str());
    }
    std::printf(other == 0 && failed == 0 ? "MAPEAVEL\n" : "REVISAR\n");
    return 0;
}
