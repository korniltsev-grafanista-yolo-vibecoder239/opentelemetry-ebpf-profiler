# Shared by the fake beam.smp variants. main spins on the CPU for about
# SPIN_SECONDS seconds (checked with time(2)) so a sampling profiler sees the
# process and synchronizes its mappings, then exits 0.
	.text
	.globl main
	.type main, @function
main:
	pushq %rbx
	xorl %edi, %edi
	call time@PLT
	movq %rax, %rbx
1:	movl $1000000, %ecx
2:	decl %ecx
	jnz 2b
	xorl %edi, %edi
	call time@PLT
	subq %rbx, %rax
	cmpq $SPIN_SECONDS, %rax
	jl 1b
	xorl %eax, %eax
	popq %rbx
	ret
	.size main, .-main
	.section .note.GNU-stack,"",@progbits
