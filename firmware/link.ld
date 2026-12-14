/* VideoCore copies kernel.img directly into RAM. The VMA is the LMA,
   including for initialized .data. Keep the entire image below 32 MiB. */
OUTPUT_ARCH(arm)
ENTRY(_start)
MEMORY {
    RAM (rwx) : ORIGIN = 0x8000, LENGTH = 32M - 0x8000
}

SECTIONS {
    .text : ALIGN(32) {
        KEEP(*(.text.boot))
        *(.text .text.*)
    } > RAM
    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    } > RAM
    .data : ALIGN(16) {
        *(.data .data.* .sdata .sdata.*)
        *(.got .got.*)
    } > RAM
    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.* .sbss .sbss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    } > RAM
    .stacks (NOLOAD) : ALIGN(16) {
        __stack_start = .;
        . += 1K;  __und_top = .;
        . += 1K;  __abt_top = .;
        . += 1K;  __fiq_top = .;
        . += 1K;  __sys_top = .;
        __irq_bottom = .;
        . += 64K; __irq_top = .;
        __svc_bottom = .;
        . += 2M;  __svc_top = .;
    } > RAM
    /DISCARD/ : { *(.ARM.exidx* .ARM.extab* .eh_frame* .comment) }
}

ASSERT(_start == ORIGIN(RAM), "kernel entry must be the first byte at 0x8000")
ASSERT(__bss_end <= __stack_start, "RAM data overlaps stacks")
ASSERT(__svc_top <= ORIGIN(RAM) + LENGTH(RAM), "firmware exceeds RAM budget")
