#pragma once

#include <stdint.h>

#define IMAGE_DOS_SIGNATURE     0x5A4D
#define IMAGE_NT_SIGNATURE      0x4550
#define IMAGE_NT_OPTIONAL_HDR32 0x10B
#define IMAGE_NT_OPTIONAL_HDR64 0x20B

#define IMAGE_DIR_EXPORT       0
#define IMAGE_DIR_IMPORT       1
#define IMAGE_DIR_RESOURCE     2
#define IMAGE_DIR_EXCEPTION    3
#define IMAGE_DIR_SECURITY     4
#define IMAGE_DIR_RELOCS       5
#define IMAGE_DIR_DEBUG        6
#define IMAGE_DIR_ARCH         7
#define IMAGE_DIR_GLOBALPTR    8
#define IMAGE_DIR_TLS          9
#define IMAGE_DIR_LOAD_CONFIG  10
#define IMAGE_DIR_BOUND_IMPORT 11
#define IMAGE_DIR_IAT          12
#define IMAGE_DIR_DELAY_IMPORT 13
#define IMAGE_DIR_COM_DESC     14
#define IMAGE_DIR_ENTRIES      16

#define IMAGE_RELOC_ABSOLUTE   0
#define IMAGE_RELOC_HIGH       1
#define IMAGE_RELOC_LOW        2
#define IMAGE_RELOC_HIGHLOW    3
#define IMAGE_RELOC_HIGHADJ    4
#define IMAGE_RELOC_SPECIFIC_5 5
#define IMAGE_RELOC_RESERVED   6
#define IMAGE_RELOC_SPECIFIC_7 7
#define IMAGE_RELOC_SPECIFIC_8 8
#define IMAGE_RELOC_SPECIFIC_9 9
#define IMAGE_RELOC_DIR64      10
#define IMAGE_RELOC_OFFSET(x)  (x & 0xFFF)

struct nt_image_file_head_t
{
    uint16_t machine;
    uint16_t number_of_sections;
    uint32_t time_stamp;
    uint32_t symbol_table;
    uint32_t number_of_symbols;
    uint16_t optional_head_sz;
    uint16_t characts;
};

struct nt_image_section_head_t
{
    uint8_t name[8];

    union
    {
        uint32_t physical;
        uint32_t size;
    } misc;

    uint32_t va;
    uint32_t raw_size;
    uint32_t raw_data;
    uint32_t relocs_data;
    uint32_t linenumbers;
    uint16_t relocs_cnt;
    uint16_t linenumbers_cnt;
    uint32_t characts;
};

struct nt_image_data_dir_t
{
    uint32_t va;
    uint32_t size;
};

struct nt_image_optional_head_t
{
    uint16_t magic;
    uint8_t  major_linker_ver;
    uint8_t  minor_linker_ver;
    uint32_t size_of_code;
    uint32_t size_of_init_data;
    uint32_t size_of_uninit_data;
    uint32_t entry_point;
    uint32_t base_of_code;
    uint64_t image_base;
    uint32_t section_align;
    uint32_t file_align;
    uint16_t major_os_ver;
    uint16_t minor_os_ver;
    uint16_t major_image_ver;
    uint16_t minor_image_ver;
    uint16_t major_subsystem_ver;
    uint16_t minor_subsystem_ver;
    uint32_t win32_ver;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint32_t checksum;
    uint16_t subsystem;
    uint16_t dll_characts;
    uint64_t size_of_stack_reserve;
    uint64_t size_of_stack_commit;
    uint64_t size_of_heap_reserve;
    uint64_t size_of_heap_commit;
    uint32_t loader_flags;
    uint32_t number_of_rva_and_sizes;

    nt_image_data_dir_t data_directory[IMAGE_DIR_ENTRIES];
};

struct nt_image_dos_head_t
{
    uint16_t magic;
    uint16_t last_page_bytes;
    uint16_t pages_cnt;
    uint16_t relocs;
    uint16_t header_sz;
    uint16_t min_alloc;
    uint16_t max_alloc;
    uint16_t ss;
    uint16_t sp;
    uint16_t checksum;
    uint16_t ip;
    uint16_t cs;
    uint16_t lfarlc;
    uint16_t overlays;
    uint16_t reserved[4];
    uint16_t oem_id;
    uint16_t oem_info;
    uint16_t reserved2[10];
    int32_t  lfanew;
};

struct nt_image_export_dir_t
{
    uint32_t characts;
    uint32_t time_stamp_date;
    uint16_t major_ver;
    uint16_t minor_ver;
    uint32_t name;
    uint32_t base;
    uint32_t funcs_num;
    uint32_t names_num;
    uint32_t funcs_addr;
    uint32_t names_addr;
    uint32_t ordinals_addr;
};

struct nt_image_import_desc_t
{
    union
    {
        uint32_t characts;
        uint32_t original;
    } thunk;

    uint32_t time_date_stamp;
    uint32_t chain;
    uint32_t name;
    uint32_t first_thunk;
};

struct nt_image_thunk_data_t
{
    union
    {
        uint64_t forwarder_string;
        uint64_t function;
        uint64_t ordinal;
        uint64_t address_of_data;
    } u1;
};

struct nt_image_import_name_t
{
    uint16_t hint;
    char     name[1];
};

struct nt_image_headers_t
{
    uint32_t                 signature;
    nt_image_file_head_t     file;
    nt_image_optional_head_t optional;
};

struct nt_image_base_reloc_t
{
    uint32_t va;
    uint32_t size;
};

static nt_image_headers_t* nt_get_base(uint8_t* base)
{
    nt_image_dos_head_t* dos = (nt_image_dos_head_t*)base;
    return (nt_image_headers_t*)(base + dos->lfanew);
}

static uint8_t* nt_get_export(uint8_t* base, const char* name)
{
    nt_image_export_dir_t* exports = (nt_image_export_dir_t*)(
        base + nt_get_base(base)->optional.data_directory[IMAGE_DIR_EXPORT].va);
    uint32_t* names = (uint32_t*)(base + exports->names_addr);

    const auto string_compare = [](char* left, char* right)
    {
        while (*left == *right++)
        {
            if (*left++ == 0) return 0;
        }
        return (*(char*)left - *(char*)--right);
    };

    for (uint64_t idx = 0; idx < exports->names_num; ++idx)
    {
        char* symbol = (char*)(base + names[idx]);

        if (string_compare(symbol, (char*)name) == 0)
        {
            uint32_t* rva = (uint32_t*)(base + exports->funcs_addr);
            uint16_t* ordinal = (uint16_t*)(base + exports->ordinals_addr);
            return (uint8_t*)base + rva[ordinal[idx]];
        }
    }

    return 0;
}

static nt_image_section_head_t* nt_first_section(uint8_t* base)
{
#define CRT_OFFSETOF(st, m) ((uint64_t)&(((st*)0)->m))
    nt_image_headers_t* head = nt_get_base(base);
    return ((nt_image_section_head_t*)(
        (uint64_t)(head) + CRT_OFFSETOF(nt_image_headers_t, optional) + (head)->file.optional_head_sz));
}

static uint64_t nt_rel_translate(uint8_t* base, uint64_t relative)
{
    nt_image_section_head_t* section = nt_first_section(base);

    for (uint16_t idx = 0; idx < nt_get_base(base)->file.number_of_sections; idx++, section++)
    {
        if (relative >= section->va && relative < section->va + section->misc.size)
        {
            return (((uint64_t)base) + section->raw_data + (relative - section->va));
        }
    }

    return 0;
}
