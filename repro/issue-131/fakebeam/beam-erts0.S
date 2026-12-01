# Fake beam.smp with every symbol the BEAM loader reads for OTP 27, except that
# etp_erts_version has st_size 0. The loader on base gets past all other
# symbols and panics at interpreter/beam/beam.go:227.
#ifndef SPIN_SECONDS
#define SPIN_SECONDS 600
#endif
#include "common.inc"

	.data
	.globl etp_otp_release
	.type etp_otp_release, @object
etp_otp_release:
	.asciz "27"
	.size etp_otp_release, 3

	.globl etp_erts_version
	.type etp_erts_version, @object
etp_erts_version:
	.asciz "15.0"
	.size etp_erts_version, 0

	.p2align 3
	# Local symbol: the loader finds "r" in .symtab, as in a real beam.smp.
	.type r, @object
r:	.zero 8
	.size r, 8

	.globl the_active_code_index
	.type the_active_code_index, @object
the_active_code_index:
	.long 0
	.size the_active_code_index, 4

	.p2align 3
	.globl erts_atom_table
	.type erts_atom_table, @object
erts_atom_table:
	.zero 128
	.size erts_atom_table, 128

	.globl etp_ptr_mask
	.type etp_ptr_mask, @object
etp_ptr_mask:
	.quad 0xfffffffffffffffc
	.size etp_ptr_mask, 8

	.globl etp_header_subtag_mask
	.type etp_header_subtag_mask, @object
etp_header_subtag_mask:
	.quad 0x3f
	.size etp_header_subtag_mask, 8

	.globl etp_heap_bits_subtag
	.type etp_heap_bits_subtag, @object
etp_heap_bits_subtag:
	.quad 0x24
	.size etp_heap_bits_subtag, 8

	.globl beam_normal_exit
	.type beam_normal_exit, @object
beam_normal_exit:
	.quad 0
	.size beam_normal_exit, 8
