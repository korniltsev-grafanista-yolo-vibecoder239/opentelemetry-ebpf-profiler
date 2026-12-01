/* A 2 MiB NOP sled that loops forever: whatever page a sample lands on is
 * plain native code of libsled.so with valid CFI (called via a normal call, so
 * CFA = rsp + 8 everywhere). */
	.text
	.globl	sled_spin
	.type	sled_spin, @function
	.p2align 12
sled_spin:
	.cfi_startproc
1:
	.fill	(2 * 1024 * 1024) - 16, 1, 0x90
	jmp	1b
	.cfi_endproc
	.size	sled_spin, .-sled_spin
	.section .note.GNU-stack,"",@progbits
