# Builds the fake beam.smp variants into out/<variant>/beam.smp. Each one must
# be named beam.smp: the BEAM loader only looks at files matching
# (^|/)beam\.smp. SPIN=<seconds> overrides how long main spins.
CC ?= gcc
SPIN ?= 600
VARIANTS = beam-otp0 beam-erts0 beam-valid
OUT ?= out

all: $(VARIANTS:%=$(OUT)/%/beam.smp)

$(OUT)/%/beam.smp: %.S common.inc
	mkdir -p $(dir $@)
	$(CC) -rdynamic -no-pie -DSPIN_SECONDS=$(SPIN) -o $@ $<

clean:
	rm -rf $(OUT)

.PHONY: all clean
