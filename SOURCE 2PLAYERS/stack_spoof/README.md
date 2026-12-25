# stack_spoof (port)

Base: [vmptrst/spoof_call](https://github.com/vmptrst/spoof_call) (BSD-3-Clause),
que implementa a linhagem SilentMoonwalk/Moonwalk++.

Arquivos modificados em relação ao upstream:

- `helpers.h`: removidos os `OPTIONAL` da SAL do MSVC; `get_function_entry`
  devolve `PRUNTIME_FUNCTION` (compatível com MinGW).
- `builder.h`: `__forceinline` → `always_inline`; `_AddressOfReturnAddress()`
  → helper com `__builtin_frame_address(0)+8`; includes de `<type_traits>` e
  `<cstring>`.
- `native.S`: `native.asm` convertido para GAS Intel; `jmp qword ptr [rax]`
  → `jmp rax` (o alvo é o endereço da função).
- `stack_spoof.cpp/.h` e `stack_spoof_asm.S` (na raiz de `SOURCE 2PLAYERS`):
  API `stack_spoof::*` e wrappers das APIs de alto sinal.

Compilar o agente com `-fno-omit-frame-pointer` (build_final.bat já inclui).

Teste: `test_stack_spoof.cpp` (wrapper + chamador oculto na pilha).
