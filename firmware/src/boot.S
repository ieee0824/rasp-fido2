@ ARM1176JZF-S, direct entry in ARM state with MMU off.
.syntax unified
.cpu arm1176jzf-s
.arm
.section .text.boot, "ax", %progbits
.balign 32
.global _start
.type _start, %function
_start:
    cpsid aif
    cps #0x13                      @ run main in Supervisor mode
    @ Zero W ACT is active-low GPIO47 (bank 1 bit 15). Show ARM entry
    @ before touching caches, stacks, the Rust runtime or the hardware RNG.
    ldr r3, =0x20200000
    mov r2, #(1 << 15)
    str r2, [r3, #0x2c]            @ GPCLR1
    ldr r1, [r3, #0x10]            @ GPFSEL4
    bic r1, r1, #(7 << 21)
    orr r1, r1, #(1 << 21)
    str r1, [r3, #0x10]
    mov r0, #0
    mcr p15, 0, r0, c7, c5, 0      @ invalidate instruction cache
    mrc p15, 0, r1, c1, c0, 0
    bic r1, r1, #(1 << 13)         @ SCTLR.V = 0, use VBAR
    bic r1, r1, #(1 << 1)          @ SCTLR.A = 0
    orr r1, r1, #(1 << 22)         @ SCTLR.U = 1, ARMv6 unaligned accesses
    orr r1, r1, #(1 << 12)         @ enable I-cache only
    mcr p15, 0, r1, c1, c0, 0
    adr r1, vectors
    mcr p15, 0, r1, c12, c0, 0
    mcr p15, 0, r0, c7, c5, 4      @ instruction synchronization barrier

    ldr r1, =__bss_start
    ldr r2, =__bss_end
1:  cmp r1, r2
    strlo r0, [r1], #4
    blo 1b

    @ Give every banked stack a known fill pattern for high-water testing.
    ldr r0, =0xA55A9669
    ldr r1, =__stack_start
    ldr r2, =__svc_top
2:  str r0, [r1], #4
    cmp r1, r2
    blo 2b

    cps #0x1b
    ldr sp, =__und_top
    cps #0x17
    ldr sp, =__abt_top
    cps #0x11
    ldr sp, =__fiq_top
    cps #0x1f
    ldr sp, =__sys_top
    cps #0x12
    ldr sp, =__irq_top
    cps #0x13
    ldr sp, =__svc_top
    bl rust_main
    b fault
.size _start, . - _start

.balign 32
vectors:
    b _start
    b fault                        @ undefined instruction
    b fault                        @ SVC
    b fault                        @ prefetch abort
    b fault                        @ data abort
    b fault
    b irq_entry
    b fault                        @ FIQ

irq_entry:
    @ Interrupts remain masked in the handler. AAPCS preserves r4-r11.
    sub lr, lr, #4
    push {r0-r3, r12, lr}          @ SP must remain 8-byte aligned
    clrex
    bl rust_irq
    mov r0, #0
    mcr p15, 0, r0, c7, c10, 4     @ complete peripheral writes before return
    ldmia sp!, {r0-r3, r12, pc}^   @ restore CPSR from SPSR_irq

fault:
    cpsid aif
    @ Unbroken rapid flashing. No working stack or interrupts required.
    ldr r3, =0x20200000
    mov r2, #(1 << 15)
    ldr r4, =0x20003004
    ldr r5, =100000
3:  str r2, [r3, #0x2c]
    ldr r0, [r4]
4:  ldr r1, [r4]
    sub r1, r1, r0
    cmp r1, r5
    blo 4b
    str r2, [r3, #0x20]
    ldr r0, [r4]
5:  ldr r1, [r4]
    sub r1, r1, r0
    cmp r1, r5
    blo 5b
    b 3b
.ltorg
