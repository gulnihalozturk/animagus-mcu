# Animagus, HCTR2 and AES-XTS on the nRF52840 (Cortex-M4F) and the
# STM32H553 (Cortex-M33), bare metal.
#
#   make [CHIP=stm32h553]  build build/<chip>/animagus.{elf,hex,bin}
#   make flash             program the board (nRF52840 DK: nrfjprog;
#                          STM32H553: STM32_Programmer_CLI over ST-LINK)
#   make emu               run the firmware in the emulator of the chip
#                          (emu/nrf52_emu.py, emu/stm32h553_emu.py)
#   make results           emulator runs (instructions, cycle model P=1..3,
#                          hardware-latency variations), full self-test,
#                          footprint -> results/<chip>/
#   make tables            tables, the paper's appendix and README.md for both
#                          chips (after "make results" for each) -> results/,
#                          paper/appendix_mcu.tex
#   make host              build and run the portable code natively (tests)
#   make kat               regenerate src/kat_animagus.h and test_vectors/
#                          (Python 3 + cryptography; ANIMAGUS_REPO=<animagus repo>)
#   make kat-check         check python/animagus_ref.py against NIST and the
#                          repository's normative vectors, and the generated files
#   make gen               regenerate src/keccak_bi32.inc
#
# CHIP: nrf52840 (default; nRF52840 DK) or stm32h553.
# Options: OPT="-O2 ...", UART_TX_PIN=<n> (nRF52840; default 6 = P0.06, the
#          virtual COM port of the DK), SELFTEST_FULL_SPLITS=1,
#          BENCH_NTRIES=<n>, RUN_BENCHMARKS=0

CHIP   ?= nrf52840
ifeq ($(CHIP),nrf52840)
CHIPDEF    = -DCHIP_NRF52840
CPUFLAGS   = -mcpu=cortex-m4 -mthumb -mfloat-abi=soft
LDSCRIPT   = board/nrf52840.ld
BOARD_SRCS = board/platform_nrf52.c board/startup_nrf52.c board/cc310_nrf52840.c
BOARD_INC  = -Iboard
EMU        = python3 emu/nrf52_emu.py --chip $(CHIP)
else ifeq ($(CHIP),stm32h553)
CHIPDEF    = -DCHIP_STM32H553
CPUFLAGS   = -mcpu=cortex-m33 -mthumb -mfloat-abi=soft
LDSCRIPT   = board/stm32h553/stm32h553.ld
BOARD_SRCS = board/stm32h553/platform_stm32h553.c board/stm32h553/startup_stm32h553.c
BOARD_INC  = -Iboard/stm32h553
EMU        = python3 emu/stm32h553_emu.py
else
$(error CHIP must be nrf52840 or stm32h553)
endif

CROSS  ?= arm-none-eabi-
CC      = $(CROSS)gcc
OBJCOPY = $(CROSS)objcopy
SIZE    = $(CROSS)size
# -fno-schedule-insns: scheduling before register allocation raises register
# pressure on the in-order Cortex-M4 (see results/<chip>/compiler_flag.txt).
OPT    ?= -O2 -fno-schedule-insns
B      ?= build/$(CHIP)
RES     = results/$(CHIP)

UART_TX_PIN          ?= 6
SELFTEST_FULL_SPLITS ?= 0
BENCH_NTRIES         ?= 15
RUN_BENCHMARKS       ?= 1
DEFS = $(CHIPDEF) -DUART_TX_PIN=$(UART_TX_PIN) \
       -DSELFTEST_FULL_SPLITS=$(SELFTEST_FULL_SPLITS) \
       -DBENCH_NTRIES=$(BENCH_NTRIES) -DRUN_BENCHMARKS=$(RUN_BENCHMARKS)

# -ffile-prefix-map: no absolute paths of the build machine in the debug info
CFLAGS   = -std=gnu11 $(OPT) $(CPUFLAGS) -g -Wall -Wextra -Wno-pointer-sign \
           -ffunction-sections -fdata-sections -fno-common -Isrc $(BOARD_INC) $(DEFS) \
           -ffile-prefix-map=$(CURDIR)=.
LDFLAGS  = -T $(LDSCRIPT) -nostartfiles --specs=nano.specs \
           -Wl,--gc-sections -Wl,-Map=$(B)/animagus.map -Wl,--print-memory-usage

CORE_SRCS = src/aes.c src/aes_dec.c src/aes_ct.c src/arena.c src/keccak.c \
            src/sha256.c src/animagus.c \
            src/polyval.c src/hctr2.c src/xts.c src/print.c src/selftest.c \
            src/bench.c src/main.c src/testvecs/hctr2_testvecs.c \
            src/testvecs/polyval_testvecs.c src/testvecs/xctr_testvecs.c
FW_SRCS   = $(CORE_SRCS) $(BOARD_SRCS)
HDRS      = $(wildcard src/*.h src/testvecs/*.h board/*.h board/stm32h553/*.h) \
            src/keccak_round.inc src/aes_tables.inc src/keccak_bi32.inc

all: $(B)/animagus.hex $(B)/animagus.bin

$(B)/animagus.elf: $(FW_SRCS) $(HDRS) $(LDSCRIPT) Makefile
	@mkdir -p $(B)
	$(CC) $(CFLAGS) $(FW_SRCS) $(LDFLAGS) -lc -lgcc -o $@
	$(SIZE) $@

$(B)/animagus.hex: $(B)/animagus.elf
	$(OBJCOPY) -O ihex $< $@

$(B)/animagus.bin: $(B)/animagus.elf
	$(OBJCOPY) -O binary $< $@

flash: $(B)/animagus.hex
ifeq ($(CHIP),nrf52840)
	nrfjprog -f nrf52 --program $< --chiperase --verify --reset
else
	STM32_Programmer_CLI -c port=SWD -w $< -v -rst
endif

emu: $(B)/animagus.elf
	$(EMU) $< --csv $(B)/results.csv

P2  = $(EMU) $< --cycle-model 2

# Emulator runs. Instruction counts (exact) and estimated cycles (cycle
# model P = 1..3), each plus the modelled hardware latency. The extra runs
# vary one hardware latency at a time; since the time of each benchmark line
# is linear in these latencies, they give, per line, the number of hardware
# operations, from which tools/make_tables.py computes the sensitivity and
# the break-even latencies.
results: $(B)/animagus.elf
	@mkdir -p $(RES)
	$(EMU) $< --csv $(RES)/emu_results.csv > $(RES)/emu_output.txt 2>&1
	for p in 1 2 3; do $(EMU) $< --cycle-model $$p \
	  --csv $(RES)/emu_results_cycles_p$$p.csv > $(RES)/emu_output_cycles_p$$p.txt 2>&1; done
	for p in 1 2 3; do $(EMU) $< --cycle-model $$p --full-rules \
	  --csv $(RES)/emu_results_cycles_p$${p}_full.csv \
	  > $(RES)/emu_output_cycles_p$${p}_full.txt 2>&1; done
ifeq ($(CHIP),nrf52840)
	python3 emu/test_cryptocell.py > $(RES)/emu_model_tests.txt
	for prof in fast slow; do $(P2) --cc-profile $$prof \
	  --csv $(RES)/emu_results_cycles_p2_$$prof.csv > $(RES)/emu_output_cycles_p2_$$prof.txt 2>&1; done
	for k in aes-op aes-blk hash-op hash-blk; do $(P2) --cc-$$k 0 \
	  --csv $(RES)/emu_results_cycles_p2_no-$$k.csv > $(RES)/emu_output_cycles_p2_no-$$k.txt 2>&1; done
	$(P2) --ecb-cycles 0 --csv $(RES)/emu_results_cycles_p2_no-ecb.csv \
	  > $(RES)/emu_output_cycles_p2_no-ecb.txt 2>&1
else
	python3 emu/test_h5_periph.py > $(RES)/emu_model_tests.txt
	for prof in fast slow; do $(P2) --profile $$prof \
	  --csv $(RES)/emu_results_cycles_p2_$$prof.csv > $(RES)/emu_output_cycles_p2_$$prof.txt 2>&1; done
	for k in aes-blk aes-prep aes-wait icache-miss; do $(P2) --$$k 0 \
	  --csv $(RES)/emu_results_cycles_p2_no-$$k.csv > $(RES)/emu_output_cycles_p2_no-$$k.txt 2>&1; done
	for k in blk fin1 fin2 kin kout; do $(P2) --hash-off $$k \
	  --csv $(RES)/emu_results_cycles_p2_no-hash-$$k.csv \
	  > $(RES)/emu_output_cycles_p2_no-hash-$$k.txt 2>&1; done
	$(P2) --aes-keyload 1 --csv $(RES)/emu_results_cycles_p2_keyload.csv \
	  > $(RES)/emu_output_cycles_p2_keyload.txt 2>&1
	python3 tools/role_code_alignment.py > $(RES)/role_code_alignment.txt
endif
	$(MAKE) CHIP=$(CHIP) B=build/$(CHIP)-full-selftest SELFTEST_FULL_SPLITS=1 \
	  RUN_BENCHMARKS=0 all
	$(EMU) build/$(CHIP)-full-selftest/animagus.elf \
	  > $(RES)/emu_output_full_selftest.txt 2>&1
	$(MAKE) CHIP=$(CHIP) B=build/$(CHIP)-O2 OPT=-O2 BENCH_NTRIES=1 all
	$(EMU) build/$(CHIP)-O2/animagus.elf > $(RES)/emu_output_O2.txt 2>&1
	python3 tools/compare_flags.py $(RES)/emu_output_O2.txt $(RES)/emu_output.txt \
	  > $(RES)/compiler_flag.txt
	python3 tools/footprint.py --chip $(CHIP) --csv $(RES)/footprint.csv \
	  > $(RES)/footprint.txt

# Report tables for both chips (after make results for each).
tables:
	python3 tools/make_tables.py > results/summary.txt
	cat results/summary.txt

host:
	@mkdir -p build/host
	cc -std=gnu11 -O2 -Wall -Wextra -Wno-pointer-sign -Isrc $(DEFS) $(CORE_SRCS) \
	   board/platform_host.c -o build/host/animagus-host
	./build/host/animagus-host

ANIMAGUS_REPO ?= ../animagus

kat:
	python3 python/gen_kat.py $(ANIMAGUS_REPO)

kat-check:
	python3 python/test_animagus_ref.py $(ANIMAGUS_REPO)
	python3 python/gen_kat.py $(ANIMAGUS_REPO) --check

gen:
	python3 tools/gen_keccak_bi32.py

clean:
	rm -rf build

.PHONY: all flash emu results tables host kat kat-check gen clean
