#pragma once

#include <vector>
#include <type_traits>
#include <cstring>
#include <string>
#include "search.h"
#include "nt.h"

static __attribute__((always_inline)) inline void* spoof_address_of_return_address()
{
    return reinterpret_cast<void*>(
        reinterpret_cast<uintptr_t>(__builtin_frame_address(0)) + 8);
}
class uwd_builder;

template<typename T>
class spoof_wrapper
{
public:
    spoof_wrapper(uwd_builder* builder, unwind_cfg config)
        : builder_(builder), config_(config) {}

    template<typename... Args>
    T operator()(Args... args);

private:
    uwd_builder* builder_;
    unwind_cfg config_;
};

class uwd_builder
{
public:
    uwd_builder() = default;

    uwd_builder(uint64_t module_base)
    {
        setup(module_base);
    }

    void setup(uint64_t module_base)
    {
        kernel_base_ = module_base;
        entries_ = reinterpret_cast<PIMAGE_RUNTIME_FUNCTION_ENTRY>(
            get_exception_dir(kernel_base_, &rt_table_size_));
    }

private:
    union argument_holder
    {
        void*          _ptr;
        uintptr_t      _uintptr;
        float          _float;
        double         _double;
        const char*    _cstr;
        int            _int;
        unsigned int   _uint;
        bool           _bool;
        std::nullptr_t _null;

        argument_holder(void* ptr)           : _ptr(ptr) {}
        argument_holder(uintptr_t uint)      : _uintptr(uint) {}
        argument_holder(float f)             : _float(f) {}
        argument_holder(double d)            : _double(d) {}
        argument_holder(const char* cstr)    : _cstr(cstr) {}
        argument_holder(int i)               : _int(i) {}
        argument_holder(unsigned int i)      : _uint(i) {}
        argument_holder(bool b)              : _bool(b) {}
        argument_holder(std::nullptr_t null) : _null(null) {}
        argument_holder() = default;
    };

    uwd_frames get_default_frames()
    {
        uwd_frames frames;

        frames.modules[0] = reinterpret_cast<uint64_t>(GetModuleHandleW(L"kernel32.dll"));
        frames.modules[1] = reinterpret_cast<uint64_t>(GetModuleHandleW(L"ntdll.dll"));

        frames.exp[0] = nt_get_export(
            reinterpret_cast<uint8_t*>(frames.modules[0]),
            "BaseThreadInitThunk");

        frames.exp[1] = nt_get_export(
            reinterpret_cast<uint8_t*>(frames.modules[1]),
            "RtlUserThreadStart");

        return frames;
    }

public:
    template<typename T = uintptr_t>
    auto generate(T dest, uwd_frames* frames = nullptr)
    {
        unwind_cfg   config;
        unwind_info* info = nullptr;
        uint32_t     stack_offset = 0;

        uwd_frames local_frames;
        uwd_search searcher(kernel_base_, &config);

        if (frames == nullptr)
        {
            local_frames = get_default_frames();
        }
        else
        {
            memcpy(&local_frames, frames, sizeof(uwd_frames));
        }

        memset(&config, 0, sizeof(unwind_cfg));

        config.spoof_ptr = reinterpret_cast<void*>(dest);
        config.base_thread_init_thunk_ptr = local_frames.exp[0];
        config.rtl_user_thread_start_ptr = local_frames.exp[1];

        info = reinterpret_cast<unwind_info*>(
            local_frames.modules[0] +
            get_function_entry(
                local_frames.modules[0],
                reinterpret_cast<uint64_t>(local_frames.exp[0]) - local_frames.modules[0]
            )->UnwindData);
        get_stack_size_ignore_fpreg(local_frames.modules[0], info, &stack_offset);
        config.base_thread_init_thunk_size = stack_offset;

        info = reinterpret_cast<unwind_info*>(
            local_frames.modules[1] +
            get_function_entry(
                local_frames.modules[1],
                reinterpret_cast<uint64_t>(local_frames.exp[1]) - local_frames.modules[1]
            )->UnwindData);
        get_stack_size_ignore_fpreg(local_frames.modules[1], info, &stack_offset);
        config.rtl_user_thread_start_size = stack_offset;

        uint32_t table_last_index = rt_table_size_ / 12;
        uint32_t table_save_index = 0;
        uint32_t is_skip_prologue = 0;
        uint32_t is_skip_pop_rsp = 0;
        uint32_t is_skip_jmp = 0;
        uint32_t is_skip_stack_pivot = 1;
        uint32_t stack_size = 0;
        uint64_t table_target_offset = 0;

        searcher.find_frame(entries_, table_last_index, &stack_size, &table_save_index,
                            &is_skip_prologue, &table_target_offset,
                            uwd_search::frame_search_type::prolog);

        searcher.find_frame(entries_, table_last_index, &stack_size, &table_save_index,
                            &is_skip_pop_rsp, &table_target_offset,
                            uwd_search::frame_search_type::push_rbp);

        searcher.find_gadget(entries_, table_last_index, &stack_size, &table_save_index,
                             &is_skip_jmp, uwd_search::gadget_type::gdt_add_rsp);

        searcher.find_gadget(entries_, table_last_index, &stack_size, &table_save_index,
                             &is_skip_stack_pivot, uwd_search::gadget_type::gdt_jmp_rbx);

        return config;
    }

    template<typename T = uintptr_t, typename... Args>
    __attribute__((always_inline)) inline T call(unwind_cfg* config, Args... args)
    {
        constexpr auto args_cnt = sizeof...(Args);

        if constexpr (args_cnt > 0)
        {
            argument_holder args_arr[args_cnt] = {argument_holder(args)...};
            bool float_arr[args_cnt] = {std::is_floating_point<Args>::value...};

            memcpy(config->args, &args_arr, args_cnt * 8);
            memcpy(config->is_floating, &float_arr, sizeof(config->is_floating));
        }

        config->args_cnt = args_cnt;
        config->ret_addr = spoof_address_of_return_address();

        if constexpr (std::is_same_v<T, void>)
        {
            spoof_call(config);
        }
        else
        {
            if constexpr (std::is_floating_point_v<T> || std::is_same_v<T, float>)
            {
                spoof_call(config);
                return sizeof(T) == sizeof(float) ? get_float_register() : get_double_register();
            }

            return (T)(spoof_call(config));
        }
    }

    template<typename T = void, typename... Args>
    __attribute__((always_inline)) inline T invoke(uintptr_t func_addr, Args... args)
    {
        auto config = generate(func_addr);
        return call<T>(&config, args...);
    }

    template<typename T = void>
    spoof_wrapper<T> wrap(uintptr_t func_addr)
    {
        return spoof_wrapper<T>(this, generate(func_addr));
    }

private:
    uint64_t kernel_base_;
    uint32_t rt_table_size_;
    PIMAGE_RUNTIME_FUNCTION_ENTRY entries_;
};

template<typename T>
template<typename... Args>
T spoof_wrapper<T>::operator()(Args... args)
{
    return builder_->call<T>(&config_, args...);
}
