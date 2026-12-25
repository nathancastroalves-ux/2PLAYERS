// language: C++, file: icon_copy.cpp
// Copia os recursos RT_GROUP_ICON e RT_ICON do exe original para o exe final,
// bit a bit. Nada de extrair para .ico e recompilar: o Windows reescreve os
// mesmos bytes, entao todos os tamanhos (16/24/32/48/256) e a profundidade de
// cor ficam identicos ao original.

#include <windows.h>

#include <cstdio>

namespace {

HANDLE g_update = nullptr;
HMODULE g_source = nullptr;
int g_copied = 0;
int g_failed = 0;

BOOL CALLBACK copy_icon(HMODULE, LPCWSTR type, LPWSTR name, LONG_PTR) {
    HRSRC resource = FindResourceW(g_source, name, type);
    if (!resource) {
        ++g_failed;
        return TRUE;
    }
    HGLOBAL block = LoadResource(g_source, resource);
    const DWORD size = SizeofResource(g_source, resource);
    const void* data = block ? LockResource(block) : nullptr;
    if (!data || !size) {
        ++g_failed;
        return TRUE;
    }
    if (UpdateResourceW(g_update, type, name, 0, const_cast<void*>(data), size)) {
        ++g_copied;
    } else {
        ++g_failed;
    }
    return TRUE;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        std::printf("uso: icon_copy <origem.exe> <destino.exe>\n");
        return 1;
    }

    g_source = LoadLibraryExW(argv[1], nullptr,
                              LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if (!g_source) {
        std::printf("nao abriu a origem (%lu)\n", GetLastError());
        return 1;
    }

    g_update = BeginUpdateResourceW(argv[2], FALSE);
    if (!g_update) {
        std::printf("nao abriu o destino (%lu)\n", GetLastError());
        FreeLibrary(g_source);
        return 1;
    }

    EnumResourceNamesW(g_source, RT_ICON, copy_icon, 0);
    EnumResourceNamesW(g_source, RT_GROUP_ICON, copy_icon, 0);
    // manifesto: e o que faz o Windows pedir UAC (escudo) igual ao original
    EnumResourceNamesW(g_source, RT_MANIFEST, copy_icon, 0);

    const BOOL ok = EndUpdateResourceW(g_update, FALSE);
    std::printf("copiados=%d falhas=%d commit=%d\n", g_copied, g_failed, ok);
    FreeLibrary(g_source);
    return ok ? 0 : 1;
}
