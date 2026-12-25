#pragma once

#include "stack.h"
#include "impl.h"

class uwd_search
{
public:
    enum class gadget_type
    {
        gdt_add_rsp,
        gdt_jmp_rbx
    };

    enum class frame_search_type
    {
        prolog,
        push_rbp
    };

    uwd_search(uint64_t mod_base, unwind_cfg* cfg) : mod_(mod_base), cfg_(cfg) {}

    uint32_t find_frame(PIMAGE_RUNTIME_FUNCTION_ENTRY table, uint32_t last_index,
                        uint32_t* stack_size, uint32_t* save_index, uint32_t* skip,
                        uint64_t* target_off, frame_search_type type)
    {
        unwind_info* info;
        uint32_t status = 0, suitable_frames = 0;

        *stack_size = 0;

        for (uint32_t idx_iter = 0; idx_iter < last_index; idx_iter++)
        {
            info = reinterpret_cast<unwind_info*>(mod_ + table[idx_iter].UnwindData);

            if (type == frame_search_type::prolog)
            {
                status = get_stack_frame_size(mod_, info, stack_size);
            }
            else
            {
                status = search_rbp_on_stack(mod_, info, stack_size);
            }

            if (status != 0)
            {
                suitable_frames++;

                if (*skip >= suitable_frames)
                {
                    continue;
                }

                *skip = suitable_frames;
                *save_index = idx_iter;
                break;
            }
        }

        *target_off = mod_ + table[*save_index].BeginAddress;

        if (type == frame_search_type::prolog)
        {
            cfg_->frames_first_ptr = reinterpret_cast<uint64_t*>(*target_off);
            cfg_->frames_first_size = *stack_size;
        }
        else
        {
            cfg_->frames_second_ptr = reinterpret_cast<uint64_t*>(*target_off);
            cfg_->frames_second_size = *stack_size;
            cfg_->stack_offset = status;
        }

        return status;
    }

    void find_gadget(PIMAGE_RUNTIME_FUNCTION_ENTRY table, uint32_t last_index,
                     uint32_t* stack_size, uint32_t* save_index, uint32_t* skip,
                     gadget_type type)
    {
        uint32_t gadgets = 0, status = 0;
        unwind_info* info;

        const uint32_t ADD_RSP_MAGIC = 952402760;
        const uint8_t RET_OPCODE = 195;
        const uint16_t JMP_RBX_OPCODE = 9215;

        for (uint32_t idx_iter = 0; idx_iter < last_index; idx_iter++)
        {
            bool is_found = false;

            for (uint64_t fn = mod_ + table[idx_iter].BeginAddress;
                 fn < mod_ + table[idx_iter].EndAddress; fn++)
            {
                bool is_add_rsp = (*reinterpret_cast<uint32_t*>(fn) == ADD_RSP_MAGIC &&
                                   *reinterpret_cast<uint8_t*>(fn + 4) == RET_OPCODE &&
                                   type == gadget_type::gdt_add_rsp);

                bool is_jmp_rbx = (*reinterpret_cast<uint16_t*>(fn) == JMP_RBX_OPCODE &&
                                   type == gadget_type::gdt_jmp_rbx);

                if (is_add_rsp || is_jmp_rbx)
                {
                    *stack_size = 0;

                    info = reinterpret_cast<unwind_info*>(mod_ + table[idx_iter].UnwindData);
                    status = get_stack_size_ignore_fpreg(mod_, info, stack_size);

                    if (status != 0)
                    {
                        gadgets++;

                        if (*skip >= gadgets)
                        {
                            continue;
                        }

                        *skip = gadgets;

                        switch (type)
                        {
                        case gadget_type::gdt_add_rsp:
                            cfg_->gadgets_add_ptr = reinterpret_cast<void*>(fn);
                            cfg_->gadgets_add_size = *stack_size;
                            is_found = true;
                            *save_index = idx_iter;
                            break;

                        case gadget_type::gdt_jmp_rbx:
                            cfg_->gadgets_jmp_ptr = reinterpret_cast<void*>(fn);
                            cfg_->gadgets_jmp_size = *stack_size;
                            cfg_->gadgets_jmp_ref = reinterpret_cast<void*>(fn);
                            is_found = true;
                            *save_index = idx_iter;
                            break;
                        }

                        break;
                    }
                }
            }

            if (is_found)
            {
                break;
            }
        }
    }

private:
    uint64_t mod_ = 0;
    unwind_cfg* cfg_;
};
