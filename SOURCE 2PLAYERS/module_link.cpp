// language: C++, file: module_link.cpp, target: Windows x64
// Insere um LDR_DATA_TABLE_ENTRY para a imagem mapeada manualmente nas tres
// listas do PEB. E o que faz RtlPcToFileHeader resolver os PCs dessa imagem.
#include "module_link.h"
#include "api_hash.h"

#include <windows.h>
#include <winternl.h>

#include <cstring>

namespace {

// Layout do PEB_LDR_DATA / LDR_DATA_TABLE_ENTRY do Windows x64. O winternl do
// MinGW esconde parte dos campos, entao os dois structs sao declarados aqui.
struct LdrData {
    unsigned long length;
    unsigned char initialized;
    void* ss_handle;
    LIST_ENTRY in_load;
    LIST_ENTRY in_mem;
    LIST_ENTRY in_init;
};

struct LdrEntry {
    LIST_ENTRY in_load;
    LIST_ENTRY in_mem;
    LIST_ENTRY in_init;
    void* dll_base;
    void* entry_point;
    unsigned long size_of_image;
    UNICODE_STRING full_name;
    UNICODE_STRING base_name;
    unsigned long flags;
};

UNICODE_STRING* dup_string(const wchar_t* texto) {
    const size_t bytes = (wcslen(texto) + 1) * sizeof(wchar_t);
    auto* str = static_cast<UNICODE_STRING*>(
        HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(UNICODE_STRING)));
    wchar_t* buf = static_cast<wchar_t*>(HeapAlloc(GetProcessHeap(), 0, bytes));
    if (!str || !buf) return nullptr;
    memcpy(buf, texto, bytes);
    str->Buffer = buf;
    str->Length = static_cast<USHORT>(bytes - sizeof(wchar_t));
    str->MaximumLength = static_cast<USHORT>(bytes);
    return str;
}

void push_tail(LIST_ENTRY* head, LIST_ENTRY* item) {
    item->Flink = head;
    item->Blink = head->Blink;
    head->Blink->Flink = item;
    head->Blink = item;
}

}  // namespace

bool link_module_into_peb(void* base, size_t size, const wchar_t* nome) {
    if (!base || size < 0x1000) return false;
    auto* peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
    if (!peb || !peb->Ldr) return false;

    auto* entry = static_cast<LdrEntry*>(
        HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(LdrEntry)));
    if (!entry) return false;

    UNICODE_STRING* full = dup_string(nome);
    UNICODE_STRING* base_name = dup_string(nome);
    if (!full || !base_name) return false;
    entry->full_name = *full;
    entry->base_name = *base_name;

    entry->dll_base = base;
    entry->size_of_image = static_cast<unsigned long>(size);
    entry->entry_point = nullptr;
    entry->flags = 0;

    auto* ldr = reinterpret_cast<LdrData*>(peb->Ldr);
    push_tail(&ldr->in_load, &entry->in_load);
    push_tail(&ldr->in_mem, &entry->in_mem);
    push_tail(&ldr->in_init, &entry->in_init);
    return true;
}

// --- indice por endereco (LdrpModuleBaseAddressIndex) ---------------------
// Layout Win11 26100 (medido): BaseAddressIndexNode em LDR_DATA_TABLE_ENTRY+
// 0x190; a arvore global tem Root/Min em ntdll .data. O offset pode ser
// trocado por 2P_LDR_NODE_OFF (hex) para outros builds do Windows.
bool link_module_into_index(void* base, size_t size, const wchar_t* nome) {
    if (!base || size < 0x1000) return false;
    auto* peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
    if (!peb || !peb->Ldr) return false;
    auto* ldr = reinterpret_cast<LdrData*>(peb->Ldr);
    HMODULE ntdll_mod = api_hash::get_module_handle_w(L"ntdll.dll");
    if (!ntdll_mod) return false;
    BYTE* ntdll_entry = nullptr;
    for (LIST_ENTRY* it = ldr->in_load.Flink; it != &ldr->in_load; it = it->Flink) {
        auto* e = reinterpret_cast<LdrEntry*>(it);
        if (e->dll_base == reinterpret_cast<void*>(ntdll_mod)) {
            ntdll_entry = reinterpret_cast<BYTE*>(e);
            break;
        }
    }
    if (!ntdll_entry) return false;

    SIZE_T node_off = 0x190;
    wchar_t off_env[16] = {};
    if (GetEnvironmentVariableW(L"2P_LDR_NODE_OFF", off_env, 16) > 0) {
        node_off = wcstoul(off_env, nullptr, 16);
    }
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(ntdll_mod);
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(
        reinterpret_cast<BYTE*>(ntdll_mod) + dos->e_lfanew);
    const SIZE_T img_size = nt->OptionalHeader.SizeOfImage;
    BYTE* img = reinterpret_cast<BYTE*>(ntdll_mod);
    // tree = { Root, Min } em .data: acha o qword que aponta para
    // ntdll_entry+node_off e cujo Min nao e nulo.
    void** tree = nullptr;
    for (SIZE_T i = 0; i + 16 <= img_size; i += 8) {
        const ULONG_PTR v = *reinterpret_cast<ULONG_PTR*>(img + i);
        if (v == reinterpret_cast<ULONG_PTR>(ntdll_entry) + node_off) {
            const ULONG_PTR minv = *reinterpret_cast<ULONG_PTR*>(img + i + 8);
            if (minv) { tree = reinterpret_cast<void**>(img + i); break; }
        }
    }
    if (!tree) return false;

    using insert_fn = void(NTAPI*)(void*, void*, BOOLEAN, void*);
    auto insert = reinterpret_cast<insert_fn>(api_hash::resolve(api_hash::H_RtlRbInsertNodeEx));
    if (!insert) return false;

    auto* entry = static_cast<BYTE*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 0x400));
    if (!entry) return false;
    auto* le = reinterpret_cast<LdrEntry*>(entry);
    le->dll_base = base;
    le->size_of_image = static_cast<unsigned long>(size);
    le->entry_point = nullptr;
    le->flags = 0;
    UNICODE_STRING* full = dup_string(nome);
    UNICODE_STRING* base_name = dup_string(nome);
    if (full) le->full_name = *full;
    if (base_name) le->base_name = *base_name;

    BYTE* node = entry + node_off;
    BYTE* parent = nullptr;
    bool right = false;
    BYTE* cur = *reinterpret_cast<BYTE**>(tree);
    while (cur) {
        auto* ce = reinterpret_cast<LdrEntry*>(cur - node_off);
        if (reinterpret_cast<ULONG_PTR>(ce->dll_base) < reinterpret_cast<ULONG_PTR>(base)) {
            parent = cur;
            right = true;
            cur = *reinterpret_cast<BYTE**>(cur + 8);
        } else {
            parent = cur;
            right = false;
            cur = *reinterpret_cast<BYTE**>(cur + 0);
        }
    }
    insert(tree, parent, right ? TRUE : FALSE, node);
    return true;
}

// --- LdrpInvertedFunctionTables (ntdll .mrdata) ---------------------------
// Header {Count, MaxCount=0x200, flags(8 bytes)}, entradas 24 bytes a partir
// de +0x10: {FunctionTable, ImageBase, SizeOfImage, SizeOfTable/12}.
// A tabela e' privada; achamos por varredura validando as entradas contra os
// modulos do PEB. RtlPcToFileHeader consulta essa tabela no Win10/11.
bool register_inverted_function_table(void* base, size_t size, const wchar_t* nome) {
    if (!base || size < 0x1000) return false;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(
        reinterpret_cast<BYTE*>(base) + dos->e_lfanew);
    const auto& exc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exc.VirtualAddress == 0 || exc.Size == 0) return false;

    auto* peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
    if (!peb || !peb->Ldr) return false;
    auto* ldr = reinterpret_cast<LdrData*>(peb->Ldr);
    struct Mod { ULONG_PTR base; ULONG_PTR size; } mods[512];
    int nmods = 0;
    for (LIST_ENTRY* it = ldr->in_load.Flink; it != &ldr->in_load && nmods < 512; it = it->Flink) {
        auto* e = reinterpret_cast<LdrEntry*>(it);
        mods[nmods].base = reinterpret_cast<ULONG_PTR>(e->dll_base);
        mods[nmods].size = e->size_of_image;
        ++nmods;
    }
    HMODULE ntdll_mod = api_hash::get_module_handle_w(L"ntdll.dll");
    if (!ntdll_mod) return false;
    auto* ndos = reinterpret_cast<IMAGE_DOS_HEADER*>(ntdll_mod);
    auto* nnt = reinterpret_cast<IMAGE_NT_HEADERS64*>(
        reinterpret_cast<BYTE*>(ntdll_mod) + ndos->e_lfanew);
    const SIZE_T img_size = nnt->OptionalHeader.SizeOfImage;
    BYTE* img = reinterpret_cast<BYTE*>(ntdll_mod);

    struct InvEntry {
        void* function_table;
        void* image_base;
        unsigned long size_of_image;
        unsigned long size_of_table;
    };
    BYTE* table = nullptr;
    for (SIZE_T i = 0; i + 0x10 <= img_size; i += 4) {
        const unsigned long count = *reinterpret_cast<unsigned long*>(img + i);
        const unsigned long max = *reinterpret_cast<unsigned long*>(img + i + 4);
        if (max != 0x200 || count == 0 || count > 0x200) continue;
        auto* ent = reinterpret_cast<InvEntry*>(img + i + 0x10);
        bool ok = false;
        for (int k = 0; k < 3 && k < static_cast<int>(count); ++k) {
            const ULONG_PTR b = reinterpret_cast<ULONG_PTR>(ent[k].image_base);
            for (int m = 0; m < nmods; ++m) {
                if (mods[m].base == b && ent[k].size_of_image == mods[m].size) { ok = true; break; }
            }
        }
        if (ok) { table = img + i; break; }
    }
    if (!table) return false;

    unsigned long count = *reinterpret_cast<unsigned long*>(table);
    auto* ent = reinterpret_cast<InvEntry*>(table + 0x10);
    const ULONG_PTR our_base = reinterpret_cast<ULONG_PTR>(base);
    // Win11 26100 (desmontado em RtlPcToFileHeader/0x180032f40): entry[0] e'
    // um cache de fast-path; entries[1..Count-1] sao ordenadas por ImageBase
    // e procuradas por busca binaria. Inserir a partir de 1, nunca mexendo
    // no entry[0].
    unsigned long lo = 1, hi = count;
    while (lo < hi) {
        const unsigned long mid = lo + (hi - lo) / 2;
        if (reinterpret_cast<ULONG_PTR>(ent[mid].image_base) < our_base) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    const unsigned long idx = lo;
    if (idx < count && reinterpret_cast<ULONG_PTR>(ent[idx].image_base) == our_base) return true;
    if (count >= 0x200) return false;

    DWORD velho = 0;
    if (!api_hash::va_protect(table, 0x4000, PAGE_READWRITE, &velho)) return false;
    if (idx < count) {
        memmove(&ent[idx + 1], &ent[idx], (count - idx) * sizeof(InvEntry));
    }
    ent[idx].function_table = reinterpret_cast<BYTE*>(base) + exc.VirtualAddress;
    ent[idx].image_base = base;
    ent[idx].size_of_image = static_cast<unsigned long>(size);
    ent[idx].size_of_table = exc.Size / 12;  // RUNTIME_FUNCTION x64 = 12 bytes
    *reinterpret_cast<unsigned long*>(table) = count + 1;
    api_hash::va_protect(table, 0x4000, velho, &velho);
    return true;
}
