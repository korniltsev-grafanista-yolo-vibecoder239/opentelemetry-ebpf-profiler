# Fake beam.smp whose etp_otp_release has st_size 0 (the data is a valid
# "27\0" string, only the symbol size is 0). The BEAM loader on base panics at
# interpreter/beam/beam.go:155 on the first symbol it reads.
#ifndef SPIN_SECONDS
#define SPIN_SECONDS 600
#endif
#include "common.inc"

	.data
	.globl etp_otp_release
	.type etp_otp_release, @object
etp_otp_release:
	.asciz "27"
	.size etp_otp_release, 0
