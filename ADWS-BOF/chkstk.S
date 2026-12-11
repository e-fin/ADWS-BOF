/* Minimal ___chkstk_ms for BOF use with mingw.
 * Probes each page of the stack frame so the guard page gets hit in order.
 * On entry: rax = number of bytes to allocate.
 * Must preserve all registers except rax and flags. */

    .text
    .globl ___chkstk_ms
    .def   ___chkstk_ms; .scl 2; .type 32; .endef
___chkstk_ms:
    push   %rcx
    push   %rax
    cmp    $0x1000, %rax
    lea    0x18(%rsp), %rcx    /* rcx = original rsp (before our pushes + return addr) */
    jb     done
probe:
    sub    $0x1000, %rcx
    test   %eax, (%rcx)        /* touch the page */
    sub    $0x1000, %rax
    cmp    $0x1000, %rax
    ja     probe
done:
    sub    %rax, %rcx
    test   %eax, (%rcx)        /* touch the last partial page */
    pop    %rax
    pop    %rcx
    ret
