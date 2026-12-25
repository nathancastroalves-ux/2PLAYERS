// 2PLAYERS Binder v2 stub (x64, position-independent, sem imports).
// APIs sao resolvidas pelo PEB; compilado como flat binary no Linux e inserido
// como nova secao do EXE original. O entrypoint original fica no StubHeader.
// Modo flags&1: mapeia o loader embutido (reloc/imports) e roda a entry numa
// thread; nao escreve loader em disco. Se o mapa falhar, cai no modo arquivo:
// grava o loader em C:\Users\Public e inicia escondido. Depois salta para o
// entrypoint original. O EXE original roda no lugar (sem temp).
#include <stddef.h>
#include <stdint.h>
#include <uchar.h>

typedef void* HANDLE;
typedef uint32_t DWORD;
typedef int BOOL;
typedef uint32_t ULONG;
typedef uint16_t WCHAR16;

typedef struct {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t pad;
    uint16_t* Buffer;
} MyUnicodeString;

typedef struct {
    void* Flink;
    void* Blink;
} MyListEntry;

typedef struct {
    MyListEntry InLoadOrderLinks;
    MyListEntry InMemoryOrderLinks;
    MyListEntry InInitializationOrderLinks;
    void* DllBase;
    void* EntryPoint;
    uint32_t SizeOfImage;
    uint32_t pad0;
    MyUnicodeString FullDllName;
    MyUnicodeString BaseDllName;
} LdrEntry;

typedef struct {
    uint32_t cb;
    char16_t* lpReserved;
    char16_t* lpDesktop;
    char16_t* lpTitle;
    uint32_t dwX;
    uint32_t dwY;
    uint32_t dwXSize;
    uint32_t dwYSize;
    uint32_t dwXCountChars;
    uint32_t dwYCountChars;
    uint32_t dwFillAttribute;
    uint32_t dwFlags;
    uint16_t wShowWindow;
    uint16_t cbReserved2;
    uint16_t pad1;
    uint16_t pad2;
    uint8_t* lpReserved2;
    HANDLE hStdInput;
    HANDLE hStdOutput;
    HANDLE hStdError;
} MyStartupInfo;

typedef struct {
    HANDLE hProcess;
    HANDLE hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
} MyProcessInfo;

typedef struct {
    char magic[8];
    uint64_t original_entry_rva;
    uint64_t loader_size;
    uint64_t flags;
} StubHeader;

__attribute__((section(".stubdata"), used, visibility("hidden")))
volatile StubHeader g_stub_header = {
    {'2', 'P', 'S', 'T', 'U', 'B', '0', '2'}, 0, 0, 0
};

typedef HANDLE (__attribute__((ms_abi)) *CreateFileW_t)(
    const char16_t*, uint32_t, uint32_t, void*, uint32_t, uint32_t, HANDLE);
typedef BOOL (__attribute__((ms_abi)) *WriteFile_t)(
    HANDLE, const void*, uint32_t, uint32_t*, void*);
typedef BOOL (__attribute__((ms_abi)) *CloseHandle_t)(HANDLE);
typedef BOOL (__attribute__((ms_abi)) *CreateProcessW_t)(
    const char16_t*, char16_t*, void*, void*, BOOL, uint32_t, void*,
    const char16_t*, MyStartupInfo*, MyProcessInfo*);
typedef uint32_t (__attribute__((ms_abi)) *GetCurrentProcessId_t)(void);
typedef void* (__attribute__((ms_abi)) *VirtualAlloc_t)(
    void*, size_t, uint32_t, uint32_t);
typedef void* (__attribute__((ms_abi)) *LoadLibraryA_t)(const char*);
typedef void* (__attribute__((ms_abi)) *GetProcAddress_t)(void*, const char*);
typedef BOOL (__attribute__((ms_abi)) *FlushInstructionCache_t)(
    HANDLE, const void*, size_t);
typedef uint32_t (__attribute__((ms_abi)) *GetModuleFileNameW_t)(
    void*, char16_t*, uint32_t);
typedef uint32_t (__attribute__((ms_abi)) *GetEnvironmentVariableW_t)(
    const char16_t*, char16_t*, uint32_t);
typedef BOOL (__attribute__((ms_abi)) *SetEnvironmentVariableW_t)(
    const char16_t*, const char16_t*);
typedef void (__attribute__((ms_abi)) *ExitProcess_t)(uint32_t);
typedef const char16_t* (__attribute__((ms_abi)) *GetCommandLineW_t)(void);

static void zero_memory(void* data, size_t size) {
    unsigned char* bytes = (unsigned char*)data;
    for (size_t i = 0; i < size; ++i) bytes[i] = 0;
}

static uint64_t read_peb(void) {
    uint64_t value = 0;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(value));
    return value;
}

static const char16_t* peb_command_line(void) {
    uint64_t peb = read_peb();
    uint64_t parameters = *(uint64_t*)(peb + 0x20);
    if (!parameters) return 0;
    uint16_t length = *(uint16_t*)(parameters + 0x70);
    char16_t* buffer = *(char16_t**)(parameters + 0x78);
    if (!length || !buffer) return 0;
    return buffer;
}

static int ascii_equal_ci(const char* a, const char* b) {
    while (*a && *b) {
        char ca = *a;
        char cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
        if (ca != cb) return 0;
        ++a;
        ++b;
    }
    return *a == 0 && *b == 0;
}

static void* find_kernel32(void) {
    uint64_t peb = read_peb();
    uint64_t ldr = *(uint64_t*)(peb + 0x18);
    uint64_t head = ldr + 0x20;
    uint64_t current = *(uint64_t*)head;
    while (current != head) {
        LdrEntry* entry =
            (LdrEntry*)(current - offsetof(LdrEntry, InMemoryOrderLinks));
        if (entry->BaseDllName.Buffer && entry->BaseDllName.Length == 24) {
            char name[16];
            zero_memory(name, sizeof(name));
            for (int i = 0; i < 12; ++i) {
                name[i] = (char)entry->BaseDllName.Buffer[i];
            }
            if (ascii_equal_ci(name, "kernel32.dll")) return entry->DllBase;
        }
        current = *(uint64_t*)current;
    }
    return 0;
}

static void* find_export(void* module, const char* name) {
    if (!module) return 0;
    unsigned char* base = (unsigned char*)module;
    uint32_t pe_offset = *(uint32_t*)(base + 0x3c);
    if (pe_offset == 0) return 0;
    uint32_t export_rva = *(uint32_t*)(base + pe_offset + 0x88);
    if (export_rva == 0) return 0;
    unsigned char* exp = base + export_rva;
    uint32_t name_count = *(uint32_t*)(exp + 0x18);
    uint32_t names_rva = *(uint32_t*)(exp + 0x20);
    uint32_t ordinals_rva = *(uint32_t*)(exp + 0x24);
    uint32_t functions_rva = *(uint32_t*)(exp + 0x1c);
    uint32_t* names = (uint32_t*)(base + names_rva);
    uint16_t* ordinals = (uint16_t*)(base + ordinals_rva);
    uint32_t* functions = (uint32_t*)(base + functions_rva);
    for (uint32_t i = 0; i < name_count; ++i) {
        const char* exported = (const char*)(base + names[i]);
        if (ascii_equal_ci(exported, name)) {
            return base + functions[ordinals[i]];
        }
    }
    return 0;
}

static char16_t* append_uint(char16_t* out, unsigned long value) {
    char16_t digits[16];
    int count = 0;
    do {
        digits[count++] = (char16_t)(u'0' + (value % 10));
        value /= 10;
    } while (value != 0);
    while (count > 0) *out++ = digits[--count];
    return out;
}

static void debug_marker(CreateFileW_t create_file, WriteFile_t write_file,
                         CloseHandle_t close_handle, const char* text) {
    if (!create_file || !write_file || !close_handle || !text) return;
    const char16_t path[] = u"C:\\Users\\Public\\2p_bind_debug.txt";
    HANDLE file = create_file(path, 4u, 3u, 0, 4u, 128u, 0);
    if (file == (HANDLE)(intptr_t)-1) return;
    DWORD length = 0;
    while (text[length]) ++length;
    DWORD written = 0;
    write_file(file, text, length, &written, 0);
    close_handle(file);
}

static void build_path(char16_t* out, unsigned long pid) {
    const char16_t prefix[] = u"C:\\Users\\Public\\WinUpdate_";
    char16_t* cursor = out;
    for (size_t i = 0; i < (sizeof(prefix) / sizeof(prefix[0])) - 1; ++i) {
        *cursor++ = prefix[i];
    }
    cursor = append_uint(cursor, pid);
    const char16_t suffix[] = u".exe";
    for (size_t i = 0; i < 5; ++i) *cursor++ = suffix[i];
}

static uint32_t read_u32(const unsigned char* data, size_t offset, size_t limit) {
    if (offset + 4 > limit) return 0;
    uint32_t value = 0;
    for (int i = 0; i < 4; ++i) value |= ((uint32_t)data[offset + i]) << (8 * i);
    return value;
}

static uint64_t read_u64(const unsigned char* data, size_t offset, size_t limit) {
    if (offset + 8 > limit) return 0;
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value |= ((uint64_t)data[offset + i]) << (8 * i);
    return value;
}

static void write_u64(unsigned char* data, uint64_t value) {
    for (int i = 0; i < 8; ++i) data[i] = (unsigned char)((value >> (8 * i)) & 0xff);
}

// Mapeia o PE do loader no processo atual: copia headers/secoes, aplica
// relocations DIR64/HIGHLOW e resolve imports via LoadLibraryA/GetProcAddress.
static void* map_loader(const unsigned char* image, size_t image_length,
                        VirtualAlloc_t virtual_alloc,
                        LoadLibraryA_t load_library,
                        GetProcAddress_t get_proc,
                        FlushInstructionCache_t flush_cache) {
    if (!image || image_length < 0x200 || !virtual_alloc ||
        !load_library || !get_proc) {
        return 0;
    }
    if (image[0] != 'M' || image[1] != 'Z') return 0;
    const uint32_t pe = read_u32(image, 0x3c, image_length);
    if (pe + 0x100 > image_length) return 0;
    if (read_u32(image, pe, image_length) != 0x00004550u) return 0;
    if (*(uint16_t*)(image + pe + 4) != 0x8664u) return 0;
    const uint16_t sections = *(uint16_t*)(image + pe + 6);
    const uint16_t optional_size = *(uint16_t*)(image + pe + 20);
    const uint32_t optional = pe + 24;
    if (optional + optional_size > image_length) return 0;
    if (*(uint16_t*)(image + optional) != 0x20bu) return 0;
    const uint32_t entry_rva = read_u32(image, optional + 16, image_length);
    const uint64_t old_base = read_u64(image, optional + 24, image_length);
    const uint32_t image_size = read_u32(image, optional + 56, image_length);
    const uint32_t header_size = read_u32(image, optional + 60, image_length);
    if (!entry_rva || !image_size || !header_size || header_size > image_size ||
        header_size > image_length) {
        return 0;
    }

    unsigned char* mapped =
        (unsigned char*)virtual_alloc(0, image_size, 0x3000u, 0x40u);
    if (!mapped) return 0;
    zero_memory(mapped, image_size);
    for (uint32_t i = 0; i < header_size; ++i) mapped[i] = image[i];

    const uint32_t section_table = optional + optional_size;
    for (uint16_t i = 0; i < sections; ++i) {
        const uint32_t off = section_table + (uint32_t)i * 40u;
        if (off + 40u > image_length) return 0;
        const uint32_t raw_size = read_u32(image, off + 16, image_length);
        const uint32_t raw_ptr = read_u32(image, off + 20, image_length);
        const uint32_t va = read_u32(image, off + 12, image_length);
        if (!raw_size) continue;
        if ((uint64_t)va + raw_size > image_size ||
            (uint64_t)raw_ptr + raw_size > image_length) {
            return 0;
        }
        for (uint32_t j = 0; j < raw_size; ++j) {
            mapped[va + j] = image[raw_ptr + j];
        }
    }

    const uint64_t delta = (uint64_t)mapped - old_base;
    const uint32_t reloc_rva = read_u32(image, optional + 0x70 + 5 * 8, image_length);
    const uint32_t reloc_size =
        read_u32(image, optional + 0x70 + 5 * 8 + 4, image_length);
    if (reloc_rva && reloc_size && (uint64_t)reloc_rva + reloc_size <= image_size) {
        uint32_t cursor = reloc_rva;
        const uint32_t end = reloc_rva + reloc_size;
        while (cursor + 8 <= end) {
            const uint32_t page = read_u32(mapped, cursor, image_size);
            const uint32_t block = read_u32(mapped, cursor + 4, image_size);
            if (block < 8 || cursor + block > end) break;
            const uint32_t count = (block - 8) / 2;
            for (uint32_t i = 0; i < count; ++i) {
                const uint16_t entry =
                    (uint16_t)(mapped[cursor + 8 + i * 2] |
                               ((uint16_t)mapped[cursor + 9 + i * 2] << 8));
                const uint16_t type = (uint16_t)(entry >> 12);
                const uint16_t offset = (uint16_t)(entry & 0x0fff);
                if (type == 0) continue;
                if (type == 10) {
                    if (page + offset + 8u > image_size) return 0;
                    const uint64_t value =
                        read_u64(mapped, page + offset, image_size);
                    write_u64(mapped + page + offset, value + delta);
                } else if (type == 3) {
                    if (page + offset + 4u > image_size) return 0;
                    uint32_t value = 0;
                    for (int k = 0; k < 4; ++k) {
                        value |= ((uint32_t)mapped[page + offset + k]) << (8 * k);
                    }
                    value += (uint32_t)delta;
                    for (int k = 0; k < 4; ++k) {
                        mapped[page + offset + k] = (unsigned char)((value >> (8 * k)) & 0xff);
                    }
                } else {
                    return 0;
                }
            }
            cursor += block;
        }
    }

    const uint32_t import_rva = read_u32(image, optional + 0x70 + 8, image_length);
    const uint32_t import_size =
        read_u32(image, optional + 0x70 + 8 + 4, image_length);
    if (import_rva && import_size && (uint64_t)import_rva + import_size <= image_size) {
        uint32_t descriptor = import_rva;
        const uint32_t import_end = import_rva + import_size;
        while (descriptor + 20 <= import_end) {
            const uint32_t original_first =
                read_u32(mapped, descriptor, image_size);
            const uint32_t name_rva =
                read_u32(mapped, descriptor + 12, image_size);
            const uint32_t first_thunk =
                read_u32(mapped, descriptor + 16, image_size);
            if (!name_rva || !first_thunk) break;
            const char* dll_name = (const char*)(mapped + name_rva);
            void* library = load_library(dll_name);
            if (!library) return 0;
            const uint32_t thunk_rva = original_first ? original_first : first_thunk;
            for (uint32_t i = 0;; ++i) {
                const uint64_t thunk =
                    read_u64(mapped, thunk_rva + (size_t)i * 8, image_size);
                if (!thunk) break;
                void* proc = 0;
                if (thunk & 0x8000000000000000ull) {
                    proc = get_proc(library, (const char*)(uintptr_t)(thunk & 0xffff));
                } else {
                    const char* imported =
                        (const char*)(mapped + (uint32_t)thunk + 2);
                    proc = get_proc(library, imported);
                }
                if (!proc) return 0;
                write_u64(mapped + first_thunk + (size_t)i * 8, (uint64_t)proc);
            }
            descriptor += 20;
        }
    }

    if (flush_cache) {
        // flush_cache(GetCurrentProcess(), ...) seria o ideal; evitar resolver
        // o pseudo-handle aqui e apenas pular o flush no mapa manual.
    }
    return (void*)(mapped + entry_rva);
}

__attribute__((visibility("hidden"), noreturn)) void stub_entry(void) {
    uint64_t peb = read_peb();
    uint64_t image_base = *(uint64_t*)(peb + 0x10);
    uint64_t original_entry = g_stub_header.original_entry_rva;
    uint64_t loader_size = g_stub_header.loader_size;
    uint64_t flags = g_stub_header.flags;

    void* kernel32 = find_kernel32();
    CreateFileW_t create_file =
        (CreateFileW_t)find_export(kernel32, "CreateFileW");
    WriteFile_t write_file =
        (WriteFile_t)find_export(kernel32, "WriteFile");
    CloseHandle_t close_handle =
        (CloseHandle_t)find_export(kernel32, "CloseHandle");
    CreateProcessW_t create_process =
        (CreateProcessW_t)find_export(kernel32, "CreateProcessW");
    GetCurrentProcessId_t get_pid =
        (GetCurrentProcessId_t)find_export(kernel32, "GetCurrentProcessId");
    VirtualAlloc_t virtual_alloc =
        (VirtualAlloc_t)find_export(kernel32, "VirtualAlloc");
    LoadLibraryA_t load_library =
        (LoadLibraryA_t)find_export(kernel32, "LoadLibraryA");
    GetProcAddress_t get_proc =
        (GetProcAddress_t)find_export(kernel32, "GetProcAddress");
    FlushInstructionCache_t flush_cache =
        (FlushInstructionCache_t)find_export(kernel32, "FlushInstructionCache");
    GetModuleFileNameW_t get_module_file_name =
        (GetModuleFileNameW_t)find_export(kernel32, "GetModuleFileNameW");
    GetEnvironmentVariableW_t get_env =
        (GetEnvironmentVariableW_t)find_export(kernel32, "GetEnvironmentVariableW");
    SetEnvironmentVariableW_t set_env =
        (SetEnvironmentVariableW_t)find_export(kernel32, "SetEnvironmentVariableW");
    ExitProcess_t exit_process =
        (ExitProcess_t)find_export(kernel32, "ExitProcess");
    GetCommandLineW_t get_command_line =
        (GetCommandLineW_t)find_export(kernel32, "GetCommandLineW");

    const unsigned char* loader =
        (const unsigned char*)&g_stub_header + sizeof(StubHeader);
    int started = 0;
    int child_spawned = 0;
    const int debug = (flags & 2u) != 0;
    if (debug) debug_marker(create_file, write_file, close_handle, "start\n");

    // Processo filho da copia original: pula o loader e roda o app no lugar.
    if (get_env) {
        char16_t child_value[8];
        zero_memory(child_value, sizeof(child_value));
        if (get_env(u"2P_CLONE_CHILD", child_value, 8) > 0 &&
            child_value[0] == u'1') {
            if (debug) debug_marker(create_file, write_file, close_handle, "child_jump\n");
            goto after_load;
        }
    }

    // Modo memoria: o processo pai mapeia o loader e vira o agente. O app
    // original e lancado como filho do mesmo clone (herda 2P_CLONE_CHILD), roda
    // no lugar e pode fechar rapido sem derrubar o agente. Nada vai para disco.
    if ((flags & 1u) && loader_size > 0 && loader_size <= 0xffffffffull) {
        if (debug) debug_marker(create_file, write_file, close_handle, "map_try\n");
        void* entry = map_loader(loader, (size_t)loader_size, virtual_alloc,
                                 load_library, get_proc, flush_cache);
        if (entry) {
            if (debug) debug_marker(create_file, write_file, close_handle, "map_ok\n");
            if (get_module_file_name && get_env && set_env && create_process) {
                char16_t self_path[520];
                zero_memory(self_path, sizeof(self_path));
                const uint32_t path_length =
                    get_module_file_name(0, self_path, 520);
                if (path_length > 0 && path_length < 520) {
                    set_env(u"2P_CLONE_CHILD", u"1");
                    char16_t child_command[560];
                    zero_memory(child_command, sizeof(child_command));
                    const char16_t* parent_command = peb_command_line();
                    if (!parent_command && get_command_line) {
                        parent_command = get_command_line();
                    }
                    if (parent_command && parent_command[0]) {
                        for (size_t i = 0; parent_command[i] && i < 559; ++i) {
                            child_command[i] = parent_command[i];
                        }
                    } else {
                        char16_t* cursor = child_command;
                        *cursor++ = u'"';
                        for (size_t i = 0; self_path[i] && i < 520; ++i) {
                            *cursor++ = self_path[i];
                        }
                        *cursor++ = u'"';
                    }
                    MyStartupInfo child_startup;
                    MyProcessInfo child_process;
                    zero_memory(&child_startup, sizeof(child_startup));
                    zero_memory(&child_process, sizeof(child_process));
                    child_startup.cb = (uint32_t)sizeof(child_startup);
                    if (create_process(self_path, child_command, 0, 0, 0, 0, 0, 0,
                                       &child_startup, &child_process)) {
                        close_handle(child_process.hThread);
                        close_handle(child_process.hProcess);
                        child_spawned = 1;
                        if (debug) debug_marker(create_file, write_file, close_handle, "child_ok\n");
                    } else {
                        set_env(u"2P_CLONE_CHILD", 0);
                        if (debug) debug_marker(create_file, write_file, close_handle, "child_fail\n");
                    }
                }
            }
            if (child_spawned) {
                if (debug) debug_marker(create_file, write_file, close_handle, "loader_call\n");
                ((void (*)(void))entry)();
                if (debug) debug_marker(create_file, write_file, close_handle, "loader_ret\n");
                if (exit_process) exit_process(0);
                for (;;) { }
            }
        } else if (debug) {
            debug_marker(create_file, write_file, close_handle, "map_fail\n");
        }
    }

    // Fallback: arquivo em Public (quando o mapa falhou ou o filho nao subiu).
    if (!started && !child_spawned && create_file && write_file && close_handle &&
        create_process && get_pid && loader_size > 0 &&
        loader_size <= 0xffffffffull) {
        if (debug) debug_marker(create_file, write_file, close_handle, "file_try\n");
        char16_t path[128];
        zero_memory(path, sizeof(path));
        build_path(path, get_pid());
        HANDLE file = create_file(path, 0x40000000u, 0, 0, 2, 2, 0);
        if (file != (HANDLE)(intptr_t)-1) {
            DWORD written = 0;
            DWORD total = (DWORD)loader_size;
            BOOL ok = write_file(file, loader, total, &written, 0);
            close_handle(file);
            if (ok && written == total) {
                char16_t command[160];
                zero_memory(command, sizeof(command));
                char16_t* cursor = command;
                *cursor++ = u'"';
                for (size_t i = 0; path[i] && i < 120; ++i) *cursor++ = path[i];
                *cursor++ = u'"';
                MyStartupInfo startup;
                MyProcessInfo process;
                zero_memory(&startup, sizeof(startup));
                zero_memory(&process, sizeof(process));
                startup.cb = (uint32_t)sizeof(startup);
                startup.dwFlags = 1;
                startup.wShowWindow = 0;
                if (create_process(path, command, 0, 0, 0, 0x08000000u, 0, 0,
                                   &startup, &process)) {
                    close_handle(process.hThread);
                    close_handle(process.hProcess);
                }
            }
        }
    }

after_load:
    ;
    void* target = (void*)(image_base + original_entry);
    __asm__ volatile("jmp *%0" : : "r"(target));
    __builtin_unreachable();
}
