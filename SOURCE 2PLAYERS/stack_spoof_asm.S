# language: GAS assembly (Intel syntax), port of spoof_call native.asm (BSD-3-Clause, vmptrst)
.intel_syntax noprefix
.text

.globl spoof_call
.globl restore
.globl get_current_rsp
.globl get_float_register
.globl get_double_register

# offsets em struct unwind_cfg (impl.h)
.equ C_RTL_PTR, 0
.equ C_BASE_PTR, 8
.equ C_FIRST_PTR, 16
.equ C_SECOND_PTR, 24
.equ C_JMP_PTR, 32
.equ C_ADD_PTR, 40
.equ C_FIRST_SIZE, 48
.equ C_SECOND_SIZE, 56
.equ C_JMP_SIZE, 64
.equ C_ADD_SIZE, 72
.equ C_RTL_SIZE, 80
.equ C_BASE_SIZE, 88
.equ C_STACK_OFF, 96
.equ C_JMP_REF, 104
.equ C_SPOOF_PTR, 112
.equ C_RET_ADDR, 120
.equ C_ARGS_CNT, 128
.equ C_ARG1, 136
.equ C_ARG2, 144
.equ C_ARG3, 152
.equ C_ARG4, 160
.equ C_ARG5, 168
.equ C_ARG6, 176
.equ C_ARG7, 184
.equ C_ARG8, 192

get_float_register:
    ret
get_double_register:
    ret
get_current_rsp:
    mov rax, rsp
    add rax, 8
    ret

spoof_call:
    mov [rsp + 8], rbp
    mov [rsp + 0x10], rbx
    mov [rsp + 0x18], r15

    mov rbx, qword ptr [rcx + C_JMP_PTR]
    mov [rsp + 0x20], rbx
    mov rbx, rsp
    add rbx, 0x20
    mov qword ptr [rcx + C_JMP_REF], rbx

    sub rsp, 0x200
    mov rbp, rsp

    lea rax, [rip + restore]
    push rax
    lea rbx, [rsp]

    push qword ptr [rcx + C_FIRST_PTR]
    add qword ptr [rsp], 0x20

    mov rax, qword ptr [rcx + C_RET_ADDR]
    sub rax, qword ptr [rcx + C_FIRST_SIZE]
    sub rsp, qword ptr [rcx + C_SECOND_SIZE]
    mov r10, qword ptr [rcx + C_STACK_OFF]
    mov qword ptr [rsp + r10], rax

    xor rax, rax
    push rax

    mov rax, qword ptr [rcx + C_FIRST_PTR]
    sub rax, qword ptr [rcx + C_FIRST_SIZE]
    sub rsp, qword ptr [rcx + C_RTL_SIZE]
    mov qword ptr [rsp + 0x30], rax

    push qword ptr [rcx + C_RTL_PTR]
    add qword ptr [rsp], 0x21
    sub rsp, qword ptr [rcx + C_BASE_SIZE]

    push qword ptr [rcx + C_BASE_PTR]
    add qword ptr [rsp], 0x14
    sub rsp, qword ptr [rcx + C_JMP_SIZE]

    mov rax, qword ptr [rcx + C_RTL_PTR]
    sub rax, qword ptr [rcx + C_RTL_SIZE]
    mov qword ptr [rsp + 0x30], rax

    push qword ptr [rcx + C_JMP_PTR]
    mov rax, qword ptr [rcx + C_BASE_PTR]
    sub rax, qword ptr [rcx + C_SECOND_SIZE]
    sub rsp, qword ptr [rcx + C_ADD_SIZE]
    mov qword ptr [rsp + 0x30], rax

    mov r10, qword ptr [rcx + C_JMP_PTR]
    mov qword ptr [rsp + 0x38], r10
    push qword ptr [rcx + C_ADD_PTR]

    mov rax, qword ptr [rcx + C_ADD_SIZE]
    mov qword ptr [rbp + 0x28], rax
    mov qword ptr [rsp + 0x28], rax
    mov rax, qword ptr [rcx + C_SPOOF_PTR]
    jmp parameter_handler

restore:
    mov rsp, rbp
    add rsp, 0x200
    mov rbp, qword ptr [rsp + 8]
    mov rbx, qword ptr [rsp + 0x10]
    mov r15, qword ptr [rsp + 0x18]
    ret

parameter_handler:
    cmp qword ptr [rcx + C_ARGS_CNT], 8
    je ph8
    cmp qword ptr [rcx + C_ARGS_CNT], 7
    je ph7
    cmp qword ptr [rcx + C_ARGS_CNT], 6
    je ph6
    cmp qword ptr [rcx + C_ARGS_CNT], 5
    je ph5
    cmp qword ptr [rcx + C_ARGS_CNT], 4
    je ph4
    cmp qword ptr [rcx + C_ARGS_CNT], 3
    je ph3
    cmp qword ptr [rcx + C_ARGS_CNT], 2
    je ph2
    cmp qword ptr [rcx + C_ARGS_CNT], 1
    je ph1
    jmp ph0

ph8:
    push r15
    mov r15, qword ptr [rcx + C_ARG8]
    mov qword ptr [rsp + 0x48], r15
    pop r15
ph7:
    push r15
    mov r15, qword ptr [rcx + C_ARG7]
    mov qword ptr [rsp + 0x40], r15
    pop r15
ph6:
    push r15
    mov r15, qword ptr [rcx + C_ARG6]
    mov qword ptr [rsp + 0x38], r15
    pop r15
ph5:
    push r15
    mov r15, qword ptr [rcx + C_ARG5]
    mov qword ptr [rsp + 0x30], r15
    pop r15
ph4:
    mov r9, qword ptr [rcx + C_ARG4]
ph3:
    mov r8, qword ptr [rcx + C_ARG3]
ph2:
    mov rdx, qword ptr [rcx + C_ARG2]
ph1:
    mov rcx, qword ptr [rcx + C_ARG1]
ph0:
    jmp rax
