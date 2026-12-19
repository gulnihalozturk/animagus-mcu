#!/usr/bin/env python3
"""Runs the STM32H553 firmware image (build/stm32h553/animagus.elf) in an
emulated Cortex-M33 with models of the peripherals it uses.

CPU: Unicorn 2 (QEMU's ARM core), Cortex-M33 model (ARMv8-M Mainline, DSP).
Memory map of the STM32H553 (DS15167, RM0481 Rev 6), nonsecure aliases
(TrustZone disabled, TZEN = 0, the factory setting):
  flash   0x08000000  1 MiB, boot address (initial SP and reset vector)
  SRAM    0x20000000  SRAM1 + SRAM2 + SRAM3 = 128 + 80 + 96 KiB, contiguous
  RCC     0x44020C00  PWR 0x44020800  FLASH registers 0x40022000
  ICACHE  0x40030400  GPIOA..I 0x42020000..0x420223FF  USART3 0x40004800
  AES     0x420C0000  HASH 0x420C0400
  DWT, SCS            0xE0001000, 0xE000E000 (CYCCNT, DEMCR, CPACR, ...)
Any other address is unmapped: an access stops the CPU with an error, and
an unmodelled register of a mapped peripheral is a model error. The
peripheral models (emu/h5_periph.py) follow the reference manual and report
any undocumented use; the run fails if there is one.

The emulator is functional, not cycle-accurate. By default CYCCNT counts
executed instructions plus the modelled latencies of the AES and HASH
peripherals (instruction counts are exact; the latencies are those of the
selected profile). With --cycle-model P, CYCCNT instead accumulates an
estimate of CPU cycles: the Cortex-M4 instruction timings of emu/m4_timing.py
(Arm publishes no instruction timings for the Cortex-M33, whose pipeline is
also three stages; P = taken-branch refill, 1..3), plus the stalls of the
instruction cache (ICACHE model: 8 KiB, 2-way, 16-byte lines, for the
instruction fetches and the literal-pool loads; misses cost --icache-miss
cycles, the flash latency at 250 MHz with 5 wait states), plus the
peripheral latencies. Real cycle counts must be measured on a board (the
same firmware prints DWT cycles there).

    python3 emu/stm32h553_emu.py build/stm32h553/animagus.elf
                                 [--csv out.csv] [--cycle-model 2]
                                 [--profile central]
"""
import argparse
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from m4_timing import block_cost  # noqa: E402
import h5_periph as hp  # noqa: E402
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402
from elftools.elf.sections import SymbolTableSection  # noqa: E402
from capstone.arm import ARM_OP_MEM, ARM_REG_PC  # noqa: E402
from unicorn import (UC_ARCH_ARM, UC_HOOK_BLOCK, UC_HOOK_CODE,  # noqa: E402
                     UC_MODE_MCLASS, UC_MODE_THUMB, UC_PROT_ALL, UC_PROT_EXEC,
                     UC_PROT_READ, Uc, UcError)
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,  # noqa: E402
                               UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_M33)

FLASH_BASE, FLASH_SIZE = 0x08000000, 0x100000
RAM_BASE, RAM_SIZE = 0x20000000, (128 + 80 + 96) * 1024
PPB_BASE, PPB_SIZE = 0xE0000000, 0x100000
ICACHE_MISS = {"fast": 0, "central": 6, "slow": 12}


class Stm32h553:
    def __init__(self, elf_path, max_instructions, cycle_model=None, prof=None,
                 icache_miss=6, full_rules=False):
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self.uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M33)
        self.cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
        self.cs.detail = cycle_model is not None
        self.model_p = cycle_model
        self.full_rules = full_rules
        self.max_instructions = max_instructions
        self.icount = self.ccount = 0
        self.prev_ct, self.prev_end = False, None
        self.block_info = {}
        self.ppb = {}
        self.cyc_base = self.cyc_frozen = 0
        self.console = bytearray()
        self.status = None
        self.errors = []
        self.icache_stall = 0

        uc = self.uc
        uc.mem_map(FLASH_BASE, FLASH_SIZE, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_map(RAM_BASE, RAM_SIZE, UC_PROT_ALL)

        self.sc = hp.SysCtrl()
        self.gpio = hp.Gpio(self.sc)
        self.usart = hp.Usart3(self.sc, self.gpio, self._putc)
        self.icache = hp.ICache(icache_miss, timing=cycle_model is not None)
        self.aes = hp.H5Aes(self._add_latency, prof, lambda: self.sc.enabled(0x8C, 16))
        self.hash = hp.H5Hash(self._add_latency, prof, lambda: self.sc.enabled(0x8C, 17))
        self.models = [self.sc, self.gpio, self.usart, self.icache, self.aes, self.hash]

        self._page(0x40004000, {0x800: (0x400, self.usart.read, self.usart.write)})
        self._page(0x40022000, {0x000: (0x400, self.sc.read(hp.SysCtrl.FLASH),
                                        self.sc.write(hp.SysCtrl.FLASH))})
        self._page(0x40030000, {0x400: (0x400, self.icache.read, self.icache.write)})
        for pg in (0x42020000, 0x42021000, 0x42022000):
            last = 0x400 if pg == 0x42022000 else 0x1000          # up to GPIOI
            self._page(pg, {0: (last, self._gpio_rd(pg), self._gpio_wr(pg))})
        self._page(0x420C0000, {0x000: (0x400, self.aes.read, self.aes.write),
                                0x400: (0x400, self.hash.read, self.hash.write)})
        self._page(0x44020000, {0x800: (0x400, self.sc.read(hp.SysCtrl.PWR),
                                        self.sc.write(hp.SysCtrl.PWR)),
                                0xC00: (0x400, self.sc.read(hp.SysCtrl.RCC),
                                        self.sc.write(hp.SysCtrl.RCC))})
        uc.mmio_map(PPB_BASE, PPB_SIZE, self._ppb_read, None, self._ppb_write, None)

        self.symbols = self._load_elf(elf_path)
        uc.hook_add(UC_HOOK_BLOCK, self._on_block)
        # Other data reads from flash (constant tables, at most 512 bytes
        # each here: SHA-256 K, Keccak RC, POLYVAL reduction tables) are not
        # passed through the cache model: a memory-read hook on the flash
        # range makes Unicorn 2.1 misexecute this firmware. Warm, they hit.
        halt = self.symbols["platform_halt"] & ~1
        uc.hook_add(UC_HOOK_CODE, self._on_halt, begin=halt, end=halt)

    # ------------------------------------------------------------- mapping
    def _page(self, base, regions):
        """One 4 KiB MMIO page; regions: offset -> (size, read, write), with
        offsets relative to the start of each region."""
        def find(off):
            for start, (size, rd, wr) in regions.items():
                if start <= off < start + size:
                    return start, rd, wr
            return None, None, None

        def rd(uc, off, size, _):
            start, r, _w = find(off)
            if r is None:
                self.errors.append(f"read of unmapped peripheral address {base + off:#010x}")
                return 0
            return r(uc, off - start, size, None)

        def wr(uc, off, size, value, _):
            start, _r, w = find(off)
            if w is None:
                self.errors.append(f"write to unmapped peripheral address {base + off:#010x}")
                return
            w(uc, off - start, size, value, None)
        self.uc.mmio_map(base, 0x1000, rd, None, wr, None)

    def _gpio_rd(self, pg):
        return lambda uc, off, size, _: self.gpio.read(uc, pg - hp.Gpio.BASE + off, size, _)

    def _gpio_wr(self, pg):
        return lambda uc, off, size, v, _: self.gpio.write(uc, pg - hp.Gpio.BASE + off, size,
                                                           v, _)

    def _putc(self, b):
        self.console.append(b)
        sys.stdout.write(chr(b) if b != 13 else "")
        if b == 10:
            sys.stdout.flush()

    # ----------------------------------------------------------------- ELF
    def _load_elf(self, path):
        syms = {}
        with open(path, "rb") as f:
            elf = ELFFile(f)
            for seg in elf.iter_segments():
                if seg["p_type"] != "PT_LOAD" or not seg["p_filesz"]:
                    continue
                addr = seg["p_paddr"]
                if not (FLASH_BASE <= addr and addr + seg["p_filesz"] <= FLASH_BASE + FLASH_SIZE):
                    raise SystemExit(f"load segment at {addr:#x} is not in flash")
                self.uc.mem_write(addr, seg.data())
            for sec in elf.iter_sections():
                if isinstance(sec, SymbolTableSection):
                    for s in sec.iter_symbols():
                        if s.name:
                            syms[s.name] = s["st_value"]
        return syms

    # --------------------------------------------------------------- hooks
    def _on_block(self, uc, address, size, _):
        info = self.block_info.get((address, size))
        if info is None:
            code = bytes(uc.mem_read(address, size))
            lines = tuple(range(address >> 4, ((address + size - 1) >> 4) + 1))
            if self.model_p is None:
                info = (sum(1 for _ in self.cs.disasm_lite(code, address)), 0, False, lines)
            else:
                insns = list(self.cs.disasm(code, address))
                c, ct = block_cost(insns, self.full_rules)
                info = (len(insns), c, ct, lines + self._literal_lines(insns))
            self.block_info[(address, size)] = info
        n, c, ct, lines = info
        self.icount += n
        if self.model_p is not None:
            if self.prev_ct and address != self.prev_end:
                self.ccount += self.model_p                      # taken branch
            self.ccount += c
            self.prev_ct = ct
            self.prev_end = address + size
            if FLASH_BASE <= address < FLASH_BASE + FLASH_SIZE:
                for ln in lines:
                    s = self.icache.access(ln)
                    self.ccount += s
                    self.icache_stall += s
        if self.icount > self.max_instructions:
            print(f"\n[emu] instruction limit reached at pc={address:#010x}", file=sys.stderr)
            uc.emu_stop()

    @staticmethod
    def _literal_lines(insns):
        """Flash lines read by the PC-relative loads of a block (literal
        pools), which also go through the instruction cache (C-AHB)."""
        out = []
        for i in insns:
            if i.insn_name().startswith("ldr") and len(i.operands) >= 2:
                op = i.operands[-1]
                if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                    a = ((i.address + 4) & ~3) + op.mem.disp
                    if FLASH_BASE <= a < FLASH_BASE + FLASH_SIZE and (a >> 4) not in out:
                        out.append(a >> 4)
        return tuple(out)

    def _on_halt(self, uc, address, size, _):
        self.status = uc.reg_read(UC_ARM_REG_R0)
        uc.emu_stop()

    def _clock(self):
        return self.icount if self.model_p is None else self.ccount

    def _cyccnt(self):
        enabled = (self.ppb.get(0xEDFC, 0) >> 24) & 1 and self.ppb.get(0x1000, 0) & 1
        if enabled:
            return (self._clock() - self.cyc_base) & 0xFFFFFFFF
        return self.cyc_frozen

    def _add_latency(self, cycles):
        self.cyc_base -= cycles

    # ----------------------------------------------------------------- PPB
    def _ppb_read(self, uc, offset, size, _):
        if offset == 0x1004:
            return self._cyccnt()
        return self.ppb.get(offset, 0)

    def _ppb_write(self, uc, offset, size, value, _):
        if offset == 0x1004:
            self.cyc_base = self._clock() - value
            self.cyc_frozen = value
            return
        was = self._cyccnt()
        self.ppb[offset] = value
        if offset in (0x1000, 0xEDFC):
            self.cyc_base = self._clock() - was
            self.cyc_frozen = was

    # ----------------------------------------------------------------- run
    def run(self):
        sp, pc = struct.unpack("<II", bytes(self.uc.mem_read(FLASH_BASE, 8)))
        self.uc.reg_write(UC_ARM_REG_SP, sp)
        try:
            self.uc.emu_start(pc | 1, 0xFFFFFFFF)
        except UcError as e:
            pcr = self.uc.reg_read(UC_ARM_REG_PC)
            lr = self.uc.reg_read(UC_ARM_REG_LR)
            name = min(((pcr - (v & ~1), n) for n, v in self.symbols.items()
                        if 0 <= pcr - (v & ~1) < 0x10000), default=(0, "?"))[1]
            print(f"\n[emu] CPU error: {e} at pc={pcr:#010x} ({name}) lr={lr:#010x}",
                  file=sys.stderr)
            return 4
        return self.status

    def all_errors(self):
        out = list(self.errors)
        for m in self.models:
            out += m.errors
        return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("elf")
    ap.add_argument("--csv", help="write the benchmark lines (CSV,...) to this file")
    ap.add_argument("--max-instructions", type=int, default=30_000_000_000)
    ap.add_argument("--cycle-model", type=int, metavar="P", choices=(1, 2, 3),
                    help="CYCCNT = estimated CPU cycles, taken-branch refill P")
    ap.add_argument("--full-rules", action="store_true",
                    help="cycle model: also apply the two load/store rules of the TRM that "
                         "the default simplifies (emu/m4_timing.py)")
    ap.add_argument("--profile", default="central", choices=sorted(hp.PROFILES),
                    help="latency profile of AES, HASH and ICACHE (see h5_periph.py)")
    ap.add_argument("--aes-blk", type=float, help="override AES block latency "
                    "(both key sizes; 0 = none)")
    ap.add_argument("--aes-prep", type=float, help="override the key preparation latency")
    ap.add_argument("--aes-wait", type=float, help="override the AES_DINR wait cycles")
    ap.add_argument("--aes-keyload", type=float, help="latency per key load (default 0; "
                    "1 counts the key loads)")
    ap.add_argument("--hash-scale", type=float, help="multiply all HASH latencies (0 = none)")
    ap.add_argument("--hash-off", action="append", default=[],
                    choices=("blk", "fin1", "fin2", "kin", "kout"),
                    help="set one kind of HASH latency to zero, both algorithms "
                    "(repeatable): blk intermediate block, fin1/fin2 last block "
                    "(padding fits / one more block), kin/kout HMAC key phases")
    ap.add_argument("--icache-miss", type=int, help="ICACHE miss penalty in cycles "
                    "(cycle model only; profile default fast 0, central 6, slow 12)")
    args = ap.parse_args()

    prof = {k: (dict(v) if isinstance(v, dict) else v)
            for k, v in hp.PROFILES[args.profile].items()}
    if args.aes_blk is not None:
        prof["aes_blk128"] = prof["aes_blk256"] = args.aes_blk
    if args.aes_prep is not None:
        prof["aes_prep128"] = prof["aes_prep256"] = args.aes_prep
    if args.aes_wait is not None:
        prof["aes_din_wait"] = args.aes_wait
    if args.aes_keyload is not None:
        prof["aes_keyload"] = int(args.aes_keyload)
    if args.hash_scale is not None:
        for a in ("sha256", "sha3_256"):
            prof[a] = {k: v * args.hash_scale for k, v in prof[a].items()}
    for kind in args.hash_off:
        for a in ("sha256", "sha3_256"):
            prof[a][kind] = 0
    miss = ICACHE_MISS[args.profile] if args.icache_miss is None else args.icache_miss
    for a in ("sha256", "sha3_256"):                     # whole cycles
        prof[a] = {k: int(round(v)) for k, v in prof[a].items()}
    for k in ("aes_blk128", "aes_blk256", "aes_prep128", "aes_prep256", "aes_din_wait"):
        prof[k] = int(round(prof[k]))

    what = ("executed instructions" if args.cycle_model is None else
            f"estimated CPU cycles (Cortex-M4 timings as proxy, P={args.cycle_model}"
            f"{', full rules' if args.full_rules else ''}; "
            f"ICACHE miss {miss} cycles)")
    s2, s3 = prof["sha256"], prof["sha3_256"]
    print(f"[emu] stm32h553 model: Unicorn Cortex-M33 + RCC/PWR/FLASH/ICACHE/GPIO/USART3/"
          f"AES/HASH/DWT; DWT->CYCCNT = {what} + peripheral latency, profile "
          f"{args.profile}: AES {prof['aes_blk128']}/{prof['aes_blk256']} per block "
          f"(128/256), key preparation {prof['aes_prep128']}/{prof['aes_prep256']}, "
          f"+{prof['aes_din_wait']} per DINR write; HASH SHA2-256 blk {s2['blk']} fin "
          f"{s2['fin1']}/{s2['fin2']} key {s2['kin']}/{s2['kout']}, SHA3-256 blk "
          f"{s3['blk']} fin {s3['fin1']}/{s3['fin2']} key {s3['kin']}/{s3['kout']}",
          file=sys.stderr)
    emu = Stm32h553(args.elf, args.max_instructions, cycle_model=args.cycle_model, prof=prof,
                    icache_miss=miss, full_rules=args.full_rules)
    t0 = time.time()
    status = emu.run()
    dt = time.time() - t0
    errors = emu.all_errors()
    for err in errors[:40]:
        print(f"[emu] model error: {err}", file=sys.stderr)
    a, h, ic = emu.aes, emu.hash, emu.icache
    print(f"\n[emu] firmware stopped in platform_halt(status={status}); "
          f"{emu.icount:,} instructions"
          + (f" (~{emu.ccount:,} est. cycles, {emu.icache_stall:,} ICACHE stall cycles; "
             f"{ic.hits:,} hits, {ic.misses:,} misses)" if args.cycle_model else "")
          + f" in {dt:.1f} s ({emu.icount / max(dt, 1e-9) / 1e6:.1f} MIPS emulated); "
          f"SYSCLK {emu.sc.sysclk / 1e6:g} MHz; AES: {a.blocks_enc:,} blocks encrypted, "
          f"{a.blocks_dec:,} decrypted, {a.key_loads:,} key loads, {a.key_preps:,} key "
          f"preparations ({a.cycles:,} cycles); HASH: {h.ops['init']:,} INIT, "
          f"{h.ops['partial']:,} partial digests, {h.ops['final']:,} last blocks, "
          f"{h.ops['kin']:,}/{h.ops['kout']:,} HMAC key phases, "
          f"{h.ops['compressions']:,} compressions ({h.cycles:,} cycles); "
          f"{emu.usart.nbytes:,} UART bytes", file=sys.stderr)
    if args.csv:
        lines = [l for l in emu.console.decode("latin-1").splitlines() if l.startswith("CSV,")]
        with open(args.csv, "w") as f:
            unit = "instructions" if args.cycle_model is None else "est_cycles"
            f.write(f"config,len,enc_{unit},dec_{unit}\n")
            for l in lines:
                f.write(l[4:].strip() + "\n")
        print(f"[emu] wrote {len(lines)} benchmark lines to {args.csv}", file=sys.stderr)
    ok = status == 0 and not errors
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
