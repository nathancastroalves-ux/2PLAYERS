#pragma once

#include "helpers.h"

#define UWD_MAX_STACK_FRAMES 200

inline unwind_code* next_code(unwind_code* code, int n = 1)
{
    return reinterpret_cast<unwind_code*>(reinterpret_cast<uint16_t*>(code) + n);
}

inline uint32_t calc_alloc_large(unwind_code*& code, uint32_t& node_idx)
{
    code = next_code(code);
    node_idx++;

    uint32_t frame_sz = code->frame_off;

    if (code->opcode_info == 0)
    {
        frame_sz *= 8;
    }
    else
    {
        code = next_code(code);
        node_idx++;
        frame_sz += code->frame_off << 16;
    }

    return frame_sz;
}

inline uint32_t calc_alloc_small(unwind_code* code)
{
    return 8 * (code->opcode_info + 1);
}

inline uint32_t calc_mach_frame(unwind_code* code)
{
    return (code->opcode_info == 0) ? 0x40 : 0x48;
}

inline uint32_t get_next_frame_off_scaled(unwind_code* code)
{
    return static_cast<uint32_t>(next_code(code)->frame_off * 8);
}

inline uint32_t get_save_nonvol_big_offset(unwind_code* code)
{
    uint32_t offset = static_cast<uint32_t>(next_code(code, 1)->frame_off);
    offset += static_cast<uint32_t>(next_code(code, 2)->frame_off) << 16;
    return offset;
}

template<typename RecurseFn>
inline uint32_t handle_chained_unwind(unwind_info* info, uint64_t mod_base, uint32_t* target_stack_off, RecurseFn recurse_fn)
{
    if (!unwind_get_chain_info(info->flags))
    {
        return 0;
    }

    uint32_t node_idx = info->code_cnt;
    if (node_idx & 1)
    {
        node_idx++;
    }

    PRUNTIME_FUNCTION chained_fn = reinterpret_cast<PRUNTIME_FUNCTION>(&info->code[node_idx]);
    unwind_info* chained_info = reinterpret_cast<unwind_info*>(mod_base + chained_fn->UnwindData);

    return recurse_fn(mod_base, chained_info, target_stack_off);
}

static uint32_t search_rbp_on_stack(uint64_t mod_base, void* unwind_info_ref, uint32_t* target_stack_off)
{
    uint32_t save_stack_off, backup_stack_off;
    uint32_t frame_offsets[UWD_MAX_STACK_FRAMES] = {0};
    uint32_t is_rbp_pushed = FALSE;

    auto info = reinterpret_cast<unwind_info*>(unwind_info_ref);
    auto code = reinterpret_cast<unwind_code*>(info->code);

    uint32_t frame_sz = 0, node_idx = 0, code_cnt = info->code_cnt;

    save_stack_off = 0;
    *target_stack_off = 0;
    backup_stack_off = *target_stack_off;

    context ctx;
    memset(&ctx, 0, sizeof(context));

    while (node_idx < code_cnt)
    {
        frame_sz = 0;

        switch (code->unwind_opcode)
        {
        case UWOP_PUSH_NONVOL:
        {
            if (code->opcode_info == RSP)
            {
                return 0;
            }

            if (code->opcode_info == RBP && is_rbp_pushed)
            {
                return 0;
            }
            else if (code->opcode_info == RBP)
            {
                save_stack_off = *target_stack_off;
                is_rbp_pushed = 1;
            }

            *target_stack_off += 8;
        }
        break;

        case UWOP_ALLOC_LARGE:
        {
            *target_stack_off += calc_alloc_large(code, node_idx);
        }
        break;

        case UWOP_ALLOC_SMALL:
        {
            *target_stack_off += calc_alloc_small(code);
        }
        break;

        case UWOP_SET_FPREG:
        {
            return 0;
        }
        break;

        case UWOP_SAVE_NONVOL:
        {
            if (code->opcode_info == RSP)
            {
                return 0;
            }

            *((uint32_t*)&ctx + code->opcode_info) = *target_stack_off + get_next_frame_off_scaled(code);

            code = next_code(code);
            node_idx++;

            if (code->opcode_info != RBP)
            {
                *target_stack_off = backup_stack_off;
                break;
            }

            if (is_rbp_pushed)
            {
                return 0;
            }

            is_rbp_pushed = TRUE;
            save_stack_off = *((uint32_t*)&ctx + code->opcode_info);
            *target_stack_off = backup_stack_off;
        }
        break;

        case UWOP_SAVE_NONVOL_BIG:
        {
            if (code->opcode_info == RSP)
            {
                return 0;
            }

            *((uint32_t*)&ctx + code->opcode_info) = *target_stack_off + get_save_nonvol_big_offset(code);

            if (code->opcode_info != RBP)
            {
                *target_stack_off = backup_stack_off;
                break;
            }

            if (is_rbp_pushed)
            {
                return 0;
            }

            save_stack_off = *((uint32_t*)&ctx + code->opcode_info);
            *target_stack_off = backup_stack_off;

            code = next_code(code, 2);
            node_idx += 2;
        }
        break;

        case UWOP_EPILOG:
        case UWOP_SAVE_XMM128:
        {
            code = next_code(code);
            node_idx++;
        }
        break;

        case UWOP_SPARE_CODE:
        case UWOP_SAVE_XMM128BIG:
        {
            code = next_code(code, 2);
            node_idx += 2;
        }
        break;

        case UWOP_PUSH_MACH_FRAME:
        {
            *target_stack_off += calc_mach_frame(code);
        }
        break;
        }

        code = next_code(code);
        node_idx++;
    }

    uint32_t chained_result = handle_chained_unwind(info, mod_base, target_stack_off, search_rbp_on_stack);
    if (chained_result)
    {
        return chained_result;
    }

    return save_stack_off;
}

static uint32_t get_stack_size_ignore_fpreg(uint64_t mod_base, void* unwind_info_ref, uint32_t* target_stack_off)
{
    uint32_t save_stack_off, backup_stack_off;
    uint32_t frame_offsets[UWD_MAX_STACK_FRAMES] = {0};

    auto info = reinterpret_cast<unwind_info*>(unwind_info_ref);
    auto code = reinterpret_cast<unwind_code*>(info->code);

    uint32_t frame_sz = 0, node_idx = 0, code_cnt = info->code_cnt;

    save_stack_off = 0;
    *target_stack_off = 0;
    backup_stack_off = *target_stack_off;

    context ctx;
    memset(&ctx, 0, sizeof(context));

    while (node_idx < code_cnt)
    {
        frame_sz = 0;

        switch (code->unwind_opcode)
        {
        case UWOP_PUSH_NONVOL:
        {
            if (code->opcode_info == RSP)
            {
                return 0;
            }
            *target_stack_off += 8;
        }
        break;

        case UWOP_ALLOC_LARGE:
        {
            *target_stack_off += calc_alloc_large(code, node_idx);
        }
        break;

        case UWOP_ALLOC_SMALL:
        {
            *target_stack_off += calc_alloc_small(code);
        }
        break;

        case UWOP_SET_FPREG:
        {
        }
        break;

        case UWOP_SAVE_NONVOL:
        {
            if (code->opcode_info == RSP)
            {
                return 0;
            }

            *((uint32_t*)&ctx + code->opcode_info) = *target_stack_off + get_next_frame_off_scaled(code);

            code = next_code(code);
            node_idx++;

            save_stack_off = *((uint32_t*)&ctx + code->opcode_info);
            *target_stack_off = backup_stack_off;
        }
        break;

        case UWOP_SAVE_NONVOL_BIG:
        {
            if (code->opcode_info == RSP)
            {
                return 0;
            }

            *((uint32_t*)&ctx + code->opcode_info) = *target_stack_off + get_save_nonvol_big_offset(code);

            save_stack_off = *((uint32_t*)&ctx + code->opcode_info);
            *target_stack_off = backup_stack_off;

            code = next_code(code, 2);
            node_idx += 2;
        }
        break;

        case UWOP_EPILOG:
        case UWOP_SAVE_XMM128:
        {
            code = next_code(code);
            node_idx++;
        }
        break;

        case UWOP_SPARE_CODE:
        case UWOP_SAVE_XMM128BIG:
        {
            code = next_code(code, 2);
            node_idx += 2;
        }
        break;

        case UWOP_PUSH_MACH_FRAME:
        {
            *target_stack_off += calc_mach_frame(code);
        }
        break;
        }

        code = next_code(code);
        node_idx++;
    }

    uint32_t chained_result = handle_chained_unwind(info, mod_base, target_stack_off, get_stack_size_ignore_fpreg);
    if (chained_result)
    {
        return chained_result;
    }

    return *target_stack_off;
}

static uint32_t get_stack_frame_size(uint64_t mod_base, void* unwind_info_ref, uint32_t* target_stack_off)
{
    uint64_t save_id;
    uint32_t frame_offsets[UWD_MAX_STACK_FRAMES] = {0};
    uint16_t _fo;

    uint32_t frame_sz = 0, node_idx = 0;
    uint32_t is_uwop_set_fpreg_hit = FALSE;

    auto info = reinterpret_cast<unwind_info*>(unwind_info_ref);
    auto code = reinterpret_cast<unwind_code*>(info->code);

    *target_stack_off = 0;

    context ctx;
    memset(&ctx, 0, sizeof(context));

    while (node_idx < info->code_cnt)
    {
        frame_sz = 0;

        switch (code->unwind_opcode)
        {
        case UWOP_PUSH_NONVOL:
        {
            if (code->opcode_info == RSP && !is_uwop_set_fpreg_hit)
            {
                return 0;
            }
            *target_stack_off += 8;
        }
        break;

        case UWOP_ALLOC_LARGE:
        {
            *target_stack_off += calc_alloc_large(code, node_idx);
        }
        break;

        case UWOP_ALLOC_SMALL:
        {
            *target_stack_off += calc_alloc_small(code);
        }
        break;

        case UWOP_SET_FPREG:
        {
            if (unwind_get_e_handler(info->flags) && unwind_get_chain_info(info->flags))
            {
                return 0;
            }

            is_uwop_set_fpreg_hit = TRUE;
            frame_sz = -0x10 * (info->frame_off);
            *target_stack_off += frame_sz;
        }
        break;

        case UWOP_SAVE_NONVOL:
        {
            if (code->opcode_info == RBP || code->opcode_info == RSP)
            {
                return 0;
            }

            code = next_code(code);
            node_idx++;

            *((uint32_t*)&ctx + code->opcode_info) = *target_stack_off + get_next_frame_off_scaled(code);
        }
        break;

        case UWOP_SAVE_NONVOL_BIG:
        {
            if (code->opcode_info == RBP || code->opcode_info == RSP)
            {
                return 0;
            }

            *((uint32_t*)&ctx + code->opcode_info) = *target_stack_off + get_save_nonvol_big_offset(code);

            code = next_code(code, 2);
            node_idx += 2;
        }
        break;

        case UWOP_EPILOG:
        case UWOP_SAVE_XMM128:
        {
            code = next_code(code);
            node_idx++;
        }
        break;

        case UWOP_SPARE_CODE:
        case UWOP_SAVE_XMM128BIG:
        {
            code = next_code(code, 2);
            node_idx += 2;
        }
        break;

        case UWOP_PUSH_MACH_FRAME:
        {
            *target_stack_off += calc_mach_frame(code);
        }
        break;
        }

        code = next_code(code);
        node_idx++;
    }

    uint32_t chained_result = handle_chained_unwind(info, mod_base, target_stack_off, get_stack_frame_size);
    if (chained_result)
    {
        return chained_result;
    }

    return is_uwop_set_fpreg_hit;
}
