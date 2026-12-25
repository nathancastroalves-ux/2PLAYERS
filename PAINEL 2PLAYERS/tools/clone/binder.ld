ENTRY(_start)
SECTIONS {
    . = 0;
    .start : { *(.start) }
    .text : { *(.text*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) }
    .stubdata : { *(.stubdata) }
    /DISCARD/ : {
        *(.idata*)
        *(.reloc*)
        *(.drectve*)
        *(.eh_frame*)
        *(.pdata*)
        *(.xdata*)
        *(.bss*)
        *(.comment*)
    }
}
