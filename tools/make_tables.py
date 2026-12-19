#!/usr/bin/env python3
"""Tables and the paper's appendix for the microcontroller measurements
(STM32H553 and nRF52840, one section).

Inputs, per chip (make CHIP=<chip> results):
  results/<chip>/emu_results.csv                 executed instructions + hardware latency
  results/<chip>/emu_results_cycles_p{1,2,3}.csv estimated cycles (model P) + latency
  results/<chip>/emu_results_cycles_p2_*.csv     P = 2 with one latency changed
  results/<chip>/footprint.csv                   tools/footprint.py

Every benchmark time is linear in the modelled hardware latencies, and the
CPU part does not depend on them (the drivers' polling loops exit on their
first test in the emulator). From the runs that set one latency to zero, the
script recovers, for every benchmark line, the exact number of hardware
operations of each kind, and splits each time into
    CPU part     executed instructions (exact) or estimated cycles (model P)
    hardware     sum over operations of (count x latency)  (estimated)
On the STM32H553 the stalls of the instruction cache are one more such term
(misses x miss penalty). The script checks that the fast and slow runs agree
with this split, then evaluates every combination of the CPU model (P = 1..3)
and the latency profiles.

Outputs: paper/appendix_mcu.tex (from paper/appendix_mcu.in.tex, whose
<<name>> fields are filled in with the numbers computed here),
results/table_mcu_*.tex, results/values.txt, and a summary on stdout
(results/summary.txt), including the claims of the text, each checked.

    python3 tools/make_tables.py > results/summary.txt
"""
import csv
import math
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
RES = os.path.join(ROOT, "results")
SIZES = ["32", "64", "256", "512", "1024", "4096"]

sys.path.insert(0, os.path.join(ROOT, "emu"))
from nrf52_emu import CC_PROFILES, CHIPS as NRF_CHIPS  # noqa: E402
import h5_periph as hp  # noqa: E402
from stm32h553_emu import ICACHE_MISS  # noqa: E402

MHZ = {"stm32h553": 250, "nrf52840": 64}
PROFILES = ("fast", "central", "slow")


# ---------------------------------------------------------------- latencies
def h5_values(m, prof):
    """Latency of each STM32H553 parameter for mode m under a profile, as the
    emulator applies it (whole cycles)."""
    pr = hp.PROFILES[prof]
    k256 = "-256-" in m or m.startswith("xts256") or m == "prim-aes256-h5"
    alg = ("sha3_256" if m.startswith(("anim-sha3", "prim-hmac3")) else "sha256")
    h = {k: int(round(v)) for k, v in pr[alg].items()}
    return dict(aes_blk=pr["aes_blk256" if k256 else "aes_blk128"],
                aes_prep=pr["aes_prep256" if k256 else "aes_prep128"],
                aes_wait=pr["aes_din_wait"], hash_blk=h["blk"], hash_fin1=h["fin1"],
                hash_fin2=h["fin2"], hash_kin=h["kin"], hash_kout=h["kout"],
                icache=ICACHE_MISS[prof], aes_keyload=0)


def nrf_values(m, prof):
    return dict(CC_PROFILES[prof], ecb=NRF_CHIPS["nrf52840"]["ecb"])


CHIP_DEF = {
    "stm32h553": dict(values=h5_values, runs={
        "aes_blk": "no-aes-blk", "aes_prep": "no-aes-prep", "aes_wait": "no-aes-wait",
        "hash_blk": "no-hash-blk", "hash_fin1": "no-hash-fin1", "hash_fin2": "no-hash-fin2",
        "hash_kin": "no-hash-kin", "hash_kout": "no-hash-kout", "icache": "no-icache-miss"},
        cpu_only=("icache",)),
    "nrf52840": dict(values=nrf_values, runs={
        "aes_op": "no-aes-op", "aes_blk": "no-aes-blk", "hash_op": "no-hash-op",
        "hash_blk": "no-hash-blk", "ecb": "no-ecb"}, cpu_only=()),
}

H5 = [("xts-h5", r"AES-XTS$^\dagger$"),
      ("hctr2-h5", r"HCTR2, constant-time POLYVAL"),
      ("hctr2-t4-h5", r"HCTR2, 4-bit POLYVAL tables"),
      ("hctr2-t8-h5", r"HCTR2, 8-bit POLYVAL tables"),
      ("anim-sha256-h5", r"Animagus (HMAC-SHA-256)"),
      ("anim-sha3-h5", r"Animagus (HMAC-SHA3-256)"),
      ("anim-sha3b8-h5", r"Animagus (HMAC-SHA3-256), B8$^\ast$")]
H5_256 = [("xts256-h5", r"AES-XTS$^\dagger$"),
          ("hctr2-256-h5", r"HCTR2, constant-time POLYVAL"),
          ("hctr2-t8-256-h5", r"HCTR2, 8-bit POLYVAL tables"),
          ("anim-sha256-256-h5", r"Animagus (HMAC-SHA-256)"),
          ("anim-sha3-256-h5", r"Animagus (HMAC-SHA3-256)"),
          ("anim-sha3b8-256-h5", r"Animagus (HMAC-SHA3-256), B8$^\ast$")]
CC = [("xts-cc", r"AES-XTS$^\dagger$"),
      ("hctr2-cc", r"HCTR2, constant-time POLYVAL"),
      ("hctr2-t4-cc", r"HCTR2, 4-bit POLYVAL tables"),
      ("hctr2-t8-cc", r"HCTR2, 8-bit POLYVAL tables"),
      ("anim-sha256-cc", r"Animagus (HMAC-SHA-256)"),
      ("anim-sha3-cc", r"Animagus (HMAC-SHA3-256)"),
      ("anim-sha3b8-cc", r"Animagus (HMAC-SHA3-256), B8$^\ast$")]
SW = [("xts", r"AES-XTS$^\dagger$"),
      ("hctr2", r"HCTR2, constant-time POLYVAL"),
      ("anim-sha256", r"Animagus (HMAC-SHA-256)"),
      ("anim-sha3", r"Animagus (HMAC-SHA3-256)"),
      ("anim-sha3b8", r"Animagus (HMAC-SHA3-256), B8$^\ast$")]
HCTR2 = {"stm32h553": ("hctr2-h5", "hctr2-t4-h5", "hctr2-t8-h5"),
         "nrf52840": ("hctr2-cc", "hctr2-t4-cc", "hctr2-t8-cc")}
ANIM = {"stm32h553": "anim-sha256-h5", "nrf52840": "anim-sha256-cc"}
PV = {"hctr2-h5": "ct32", "hctr2-t4-h5": "table4", "hctr2-t8-h5": "table8",
      "hctr2-cc": "ct32", "hctr2-t4-cc": "table4", "hctr2-t8-cc": "table8",
      "hctr2-256-h5": "ct32", "hctr2-t8-256-h5": "table8"}
TAG = {"stm32h553": "h", "nrf52840": "n"}


def load(path):
    d = {}
    with open(path) as f:
        for r in csv.reader(f):
            if r and r[0] == "CSV":
                r = r[1:]
            if len(r) != 4 or r[0] == "config":
                continue
            try:
                d.setdefault(r[0], {})[r[1]] = (int(r[2]), int(r[3]))
            except ValueError:
                continue
    return d


class Chip:
    """Benchmark lines of one chip, split into CPU part and hardware part."""

    def __init__(self, chip):
        self.chip = chip
        self.d = CHIP_DEF[chip]
        self.res = os.path.join(RES, chip)
        self.instr = load(os.path.join(self.res, "emu_results.csv"))
        self.cyc = {P: load(os.path.join(self.res, f"emu_results_cycles_p{P}.csv"))
                    for P in (1, 2, 3)}
        self.full = {P: load(os.path.join(self.res, f"emu_results_cycles_p{P}_full.csv"))
                     for P in (1, 2, 3)}
        self.var = {k: load(os.path.join(self.res, f"emu_results_cycles_p2_{run}.csv"))
                    for k, run in self.d["runs"].items()}
        self.prof = {p: load(os.path.join(self.res, f"emu_results_cycles_p2_{p}.csv"))
                     for p in ("fast", "slow")}
        kl = os.path.join(self.res, "emu_results_cycles_p2_keyload.csv")
        self.keyload = load(kl) if os.path.exists(kl) else None
        with open(os.path.join(self.res, "footprint.csv")) as f:
            self.fp = {r["mode"]: {k: int(v) for k, v in r.items() if k != "mode"}
                       for r in csv.DictReader(f)}
        self._check()

    def values(self, m, prof="central"):
        return self.d["values"](m, prof)

    def counts(self, m, s, k=0):
        """Exact number of hardware operations of each kind (and ICACHE
        misses on the STM32H553)."""
        n = {}
        cen = self.values(m)
        for p in self.d["runs"]:
            diff = self.cyc[2][m][s][k] - self.var[p][m][s][k]
            v = cen[p]
            if m.startswith("prim-"):       # some primitives print per-block averages
                n[p] = diff / v if v else 0
                continue
            if v == 0:
                if diff:
                    raise SystemExit(f"{self.chip} {m} {s}: {p} latency 0 but diff {diff}")
                n[p] = 0
                continue
            if diff % v:
                raise SystemExit(f"{self.chip} {m} {s}: latency {p} not linear ({diff}/{v})")
            n[p] = diff // v
        if self.keyload is not None and m in self.keyload:
            n["aes_keyload"] = self.keyload[m][s][k] - self.cyc[2][m][s][k]
        return n

    def hw(self, m, s, k=0, prof="central", with_cache=True):
        vals = self.values(m, prof)
        return sum(vals[p] * c for p, c in self.counts(m, s, k).items()
                   if p != "aes_keyload" and (with_cache or p not in self.d["cpu_only"]))

    def instructions(self, m, s, k=0):
        return self.instr[m][s][k] - self.hw(m, s, k, with_cache=False)

    def cpu(self, m, s, k=0, P=2):
        """CPU cycles of the timing model, without the cache stalls."""
        return self.cyc[P][m][s][k] - self.hw(m, s, k)

    def total(self, m, s, k=0, P=2, prof="central"):
        return self.cpu(m, s, k, P) + self.hw(m, s, k, prof)

    def total_full(self, m, s, k=0, P=2, prof="central"):
        """As total(), with the two load/store rules that the default timing
        model simplifies (--full-rules)."""
        return self.full[P][m][s][k] - self.hw(m, s, k) + self.hw(m, s, k, prof)

    def cpb(self, m, s, k=0, P=2, prof="central"):
        return self.total(m, s, k, P, prof) / int(s)

    def _check(self):
        for prof, d in self.prof.items():
            for m in d:
                for s in d[m]:
                    if s not in SIZES or m.startswith("prim-"):
                        continue
                    for k in (0, 1):
                        if d[m][s][k] != self.total(m, s, k, 2, prof):
                            raise SystemExit(f"{self.chip} {prof} {m} {s}: run "
                                             f"{d[m][s][k]} != split "
                                             f"{self.total(m, s, k, 2, prof)}")

    def variants(self):
        return [(P, prof) for P in (1, 2, 3) for prof in PROFILES]


def rng2(lo, hi):
    """A range with two decimals, rounded outwards."""
    return f"{math.floor(lo * 100) / 100:.2f}", f"{math.ceil(hi * 100) / 100:.2f}"


def fmt(v):
    """Three significant digits."""
    if v >= 100:
        return f"{v:.0f}"
    if v >= 10:
        return f"{v:.1f}"
    return f"{v:.2f}"


def num(v):
    return f"{v:,}".replace(",", "{,}")


def us(v):
    return num(round(v)) if v >= 1000 else fmt(v)


def speedups(c, a, b, s, k=0):
    """time(a) / time(b) over all combinations of P and the profiles."""
    return [c.total(a, s, k, P, pf) / c.total(b, s, k, P, pf) for P, pf in c.variants()]


def table_head(caption, label, ncols=7, size=r"\small"):
    return [r"\begin{table}[!hbt]", r"\caption{" + caption + "}", r"\label{" + label + "}",
            r"\centering", size, r"\renewcommand{\arraystretch}{1.2}",
            r"\setlength{\tabcolsep}{4pt}", r"\begin{tabular}{l" + "r" * (ncols - 1) + "}",
            r"\hline"]


def speed_table(h5, cc, k=0):
    what = "Encryption" if k == 0 else "Decryption"
    lines = table_head(
        what + r" cost on the STM32H553 (Arm Cortex-M33, 250~MHz) and the nRF52840 (Arm "
        r"Cortex-M4F, 64~MHz) with a 16-byte tweak, in estimated cycles per byte: the CPU "
        r"cycles of the executed instructions under the Cortex-M4 timing model ($P = 2$), "
        r"plus the instruction-cache stalls (STM32H553) and the latency of each hardware "
        r"operation (central profiles of Table~\ref{tab:mcu-latency}).",
        "tab:mcu-" + ("speed" if k == 0 else "dec"))
    lines += [r" & \multicolumn{6}{c}{Message length (bytes)} \\",
              r"Mode & " + " & ".join(SIZES) + r" \\", r"\hline\hline"]
    groups = [(h5, H5, r"STM32H553, AES-128: AES and HASH peripherals"),
              (h5, H5_256, r"STM32H553, AES-256: AES and HASH peripherals"),
              (cc, CC, r"nRF52840, AES-128: AES and SHA-256 on the CryptoCell-310"),
              (h5, SW, r"Software only, AES-128 (STM32H553 build)")]
    for i, (c, rows, title) in enumerate(groups):
        if i:
            lines.append(r"\hline")
        lines.append(r"\multicolumn{7}{l}{\emph{" + title + r"}} \\")
        for m, label in rows:
            lines.append(f"{label:48s} & " + " & ".join(fmt(c.cpb(m, s, k)) for s in SIZES)
                         + r" \\")
    lines += [r"\hline",
              r"\multicolumn{7}{l}{\footnotesize $^\dagger$Narrow-block mode, listed as a "
              r"reference only.} \\",
              r"\multicolumn{7}{l}{\footnotesize $^\ast$Role codes padded to one byte: a "
              r"measurement variant, not the specified encoding.}",
              r"\end{tabular}", r"\end{table}"]
    return "\n".join(lines) + "\n"


def latency_table():
    s2 = {p: h5_values("anim-sha256-h5", p) for p in PROFILES}
    s3 = {p: h5_values("anim-sha3b8-h5", p) for p in PROFILES}
    a1 = {p: h5_values("xts-h5", p) for p in PROFILES}
    a2 = {p: h5_values("xts256-h5", p) for p in PROFILES}
    cc = {p: CC_PROFILES[p] for p in PROFILES}

    def row(label, f):
        return f"{label} & " + " & ".join(str(f(p)) for p in PROFILES) + r" \\"
    lines = table_head(
        r"Latencies charged for the hardware operations, in cycles of the CPU clock. "
        r"STM32H553: processing times of the reference manual~\cite{stm32h5rm} (AES: "
        r"Table~394; HASH: Table~401, whose factors for the last block and the HMAC key "
        r"phases are ranges) and the flash latency for an instruction-cache miss. "
        r"nRF52840: estimated profiles (see text). The central profiles are used unless "
        r"stated otherwise.", "tab:mcu-latency", ncols=4, size=r"\footnotesize")
    lines += [r" & Fast & Central & Slow \\", r"\hline\hline",
              r"\multicolumn{4}{l}{\emph{STM32H553 (250~MHz)}} \\",
              row(r"AES block (128/256-bit key)",
                  lambda p: f"{a1[p]['aes_blk']}/{a2[p]['aes_blk']}"),
              row(r"AES key preparation (128/256-bit key)",
                  lambda p: f"{a1[p]['aes_prep']}/{a2[p]['aes_prep']}"),
              row(r"AES wait cycles per input word (after the first)",
                  lambda p: a1[p]["aes_wait"]),
              row(r"SHA2-256 block", lambda p: s2[p]["hash_blk"]),
              row(r"SHA2-256 last block (padding fits / one more block)",
                  lambda p: f"{s2[p]['hash_fin1']} / {s2[p]['hash_fin2']}"),
              row(r"SHA2-256 HMAC key phase (inner / outer)",
                  lambda p: f"{s2[p]['hash_kin']} / {s2[p]['hash_kout']}"),
              row(r"SHA3-256 block", lambda p: s3[p]["hash_blk"]),
              row(r"SHA3-256 last block (padding fits / one more block)",
                  lambda p: f"{s3[p]['hash_fin1']} / {s3[p]['hash_fin2']}"),
              row(r"SHA3-256 HMAC key phase (inner / outer)",
                  lambda p: f"{s3[p]['hash_kin']} / {s3[p]['hash_kout']}"),
              row(r"Instruction-cache miss", lambda p: a1[p]["icache"]),
              r"\hline", r"\multicolumn{4}{l}{\emph{nRF52840 (64~MHz)}} \\",
              row(r"CryptoCell: per DMA transfer (AES or SHA-256)", lambda p: cc[p]["aes_op"]),
              row(r"CryptoCell: per 16-byte AES-128 block", lambda p: cc[p]["aes_blk"]),
              row(r"CryptoCell: per 64-byte SHA-256 block", lambda p: cc[p]["hash_blk"]),
              r"\hline", r"\end{tabular}", r"\end{table}"]
    return "\n".join(lines) + "\n"


def robust_table(h5, cc):
    lines = table_head(
        r"Speed-up of Animagus with HMAC-SHA-256 over HCTR2 (time of HCTR2 divided by that "
        r"of Animagus; encryption, AES-128) under all combinations of the CPU timing model "
        r"($P = 1, 2, 3$) and the latency profiles of Table~\ref{tab:mcu-latency}. Minimum "
        r"and maximum, rounded outwards; values above 1 favor Animagus.",
        "tab:mcu-robust", size=r"\scriptsize")
    lines += [r" & \multicolumn{6}{c}{Message length (bytes)} \\",
              r"POLYVAL of HCTR2 & " + " & ".join(SIZES) + r" \\", r"\hline\hline"]
    for c, title in ((h5, r"STM32H553 (AES and HASH peripherals)"),
                     (cc, r"nRF52840 (CryptoCell-310)")):
        lines.append(r"\multicolumn{7}{l}{\emph{" + title + r"}} \\")
        for hm in HCTR2[c.chip]:
            label = {"ct32": "Constant-time", "table4": "4-bit tables",
                     "table8": "8-bit tables"}[PV[hm]]
            cells = []
            for s in SIZES:
                lo, hi = rng2(*minmax(speedups(c, hm, ANIM[c.chip], s)))
                cells.append(f"{lo}--{hi}")
            lines.append(f"{label:20s} & " + " & ".join(cells) + r" \\")
        lines.append(r"\hline")
    lines += [r"\end{tabular}", r"\end{table}"]
    return "\n".join(lines) + "\n"


def minmax(v):
    return min(v), max(v)


def role_table(h5, cc):
    lines = table_head(
        r"Cost of the two-bit role codes: Animagus with HMAC-SHA3-256 in the specified "
        r"encoding divided by the B8 variant, whose role codes are padded to one byte "
        r"(encryption, AES-128, estimated as in Table~\ref{tab:mcu-speed}). On the "
        r"STM32H553 the B8 hash inputs are whole bytes and run on the SHA-3 hardware, "
        r"while the specified ones do not and run in software; in the other rows both "
        r"run in software.", "tab:mcu-role")
    lines += [r" & \multicolumn{6}{c}{Message length (bytes)} \\",
              r"Configuration & " + " & ".join(SIZES) + r" \\", r"\hline\hline"]
    for c, a, b, label in ((h5, "anim-sha3-h5", "anim-sha3b8-h5", r"STM32H553, peripherals"),
                           (h5, "anim-sha3-256-h5", "anim-sha3b8-256-h5",
                            r"STM32H553, peripherals, AES-256"),
                           (h5, "anim-sha3", "anim-sha3b8", r"STM32H553, software only"),
                           (cc, "anim-sha3-cc", "anim-sha3b8-cc",
                            r"nRF52840, CryptoCell AES")):
        lines.append(f"{label:36s} & " + " & ".join(
            f"{c.total(a, s) / c.total(b, s):.2f}" for s in SIZES) + r" \\")
    lines += [r"\hline", r"\end{tabular}", r"\end{table}"]
    return "\n".join(lines) + "\n"


def memory_table(h5, cc):
    lines = table_head(
        r"Memory footprint with AES-128, in bytes: flash for key setup, encryption and "
        r"decryption (including the hardware drivers); static RAM (tables); per-key "
        r"context; peak stack depth; and their sum (RAM). Each configuration is built "
        r"with only the backends it uses. Key setup in $\mu$s at the clock of the chip, "
        r"estimated as in Table~\ref{tab:mcu-speed}.", "tab:mcu-memory", size=r"\footnotesize")
    lines += [r"Mode & Flash & Static & Context & Stack & RAM & Key setup \\",
              r"\hline\hline"]
    groups = [(h5, H5, r"STM32H553: AES and HASH peripherals"),
              (cc, CC[:-1], r"nRF52840: AES and SHA-256 on the CryptoCell-310"),
              (h5, SW[:-1], r"Software only (STM32H553 build)")]
    for i, (c, rows, title) in enumerate(groups):
        if i:
            lines.append(r"\hline")
        lines.append(r"\multicolumn{7}{l}{\emph{" + title + r"}} \\")
        for m, label in rows:
            f = c.fp[m]
            lines.append(f"{label:48s} & {num(f['flash'])} & {num(f['tables'])} & "
                         f"{num(f['ctx'])} & {num(f['stack'])} & {num(f['ram'])} & "
                         f"{us(f['setup_est_cycles'] / MHZ[c.chip])}" + r" \\")
    lines += [r"\hline",
              r"\multicolumn{7}{l}{\footnotesize $^\dagger$Narrow-block mode, listed as a "
              r"reference only. $^\ast$Measurement variant (see text).}",
              r"\end{tabular}", r"\end{table}"]
    return "\n".join(lines) + "\n"


def main():
    h5, cc = Chip("stm32h553"), Chip("nrf52840")
    chips = (h5, cc)
    V = {}
    out = []

    def say(*a):
        out.append(" ".join(str(x) for x in a))

    def r(x, nd=1):
        return f"{x:.{nd}f}"

    # ---- main numbers
    for c, rows in ((h5, H5 + H5_256 + SW), (cc, CC + SW)):
        say(f"== {c.chip}: estimated cycles/byte, P=2, central latencies (enc | dec) ==")
        for m, _ in rows:
            say(f"  {m:20s}" + " ".join(f"{c.cpb(m, s):8.1f}" for s in SIZES) + "  | "
                + " ".join(f"{c.cpb(m, s, 1):8.1f}" for s in SIZES))
        say(f"== {c.chip}: hardware operations per message, encryption | decryption (exact) ==")
        for m, _ in (H5 + H5_256 if c is h5 else CC):
            for k in (0, 1):
                say(f"  {m:20s}{'enc' if k == 0 else 'dec'} " + "  ".join(
                    f"{s}:" + ",".join(f"{p}={n}" for p, n in c.counts(m, s, k).items() if n)
                    for s in SIZES))
        say(f"== {c.chip}: CPU instructions per byte (exact) and share of hardware time "
            f"(P=2; STM32H553: cache stalls included) ==")
        for m, _ in (H5 + H5_256 if c is h5 else CC):
            say(f"  {m:20s}" + " ".join(f"{c.instructions(m, s) / int(s):8.1f}"
                                        for s in SIZES)
                + "   hw share " + " ".join(
                    f"{100 * c.hw(m, s) / c.total(m, s):4.0f}%" for s in SIZES))

    # ---- named values for the text
    for c in chips:
        t = TAG[c.chip]
        sfx = "-h5" if c is h5 else "-cc"
        for s in SIZES:
            V[f"{t}_anim_{s}"] = fmt(c.cpb(ANIM[c.chip], s))
            V[f"{t}_anim_dec_{s}"] = fmt(c.cpb(ANIM[c.chip], s, 1))
            V[f"{t}_sha3_{s}"] = fmt(c.cpb("anim-sha3" + sfx, s))
            V[f"{t}_b8_{s}"] = fmt(c.cpb("anim-sha3b8" + sfx, s))
            V[f"{t}_xts_{s}"] = fmt(c.cpb("xts" + sfx, s))
            V[f"{t}_sw_anim_{s}"] = fmt(c.cpb("anim-sha256", s))
            V[f"{t}_sw_sha3_{s}"] = fmt(c.cpb("anim-sha3", s))
            V[f"{t}_sw_hctr2_{s}"] = fmt(c.cpb("hctr2", s))
            V[f"{t}_role_{s}"] = r(c.total("anim-sha3" + sfx, s) / c.total("anim-sha3b8" + sfx, s), 1)
            V[f"{t}_role2_{s}"] = r(c.total("anim-sha3" + sfx, s) / c.total("anim-sha3b8" + sfx, s), 2)
            V[f"{t}_swrole_{s}"] = r(c.total("anim-sha3", s) / c.total("anim-sha3b8", s), 2)
            V[f"{t}_xtsratio_{s}"] = r(c.total(ANIM[c.chip], s) / c.total("xts" + sfx, s), 1)
            for hm in HCTR2[c.chip]:
                V[f"{t}_{PV[hm]}_{s}"] = fmt(c.cpb(hm, s))
                V[f"{t}_speedup_{PV[hm]}_{s}"] = r(c.total(hm, s) / c.total(ANIM[c.chip], s))
                V[f"{t}_speedup2_{PV[hm]}_{s}"] = r(c.total(hm, s) / c.total(ANIM[c.chip], s), 2)
        for s in ("32", "4096"):
            V[f"{t}_us_anim_{s}"] = fmt(c.total(ANIM[c.chip], s) / MHZ[c.chip])
            V[f"{t}_mbs_anim_{s}"] = r(int(s) * MHZ[c.chip] / c.total(ANIM[c.chip], s), 1)
            V[f"{t}_ms_sha3_{s}"] = r(c.total("anim-sha3" + sfx, s) / MHZ[c.chip] / 1000, 2)
            V[f"{t}_ms_b8_{s}"] = r(c.total("anim-sha3b8" + sfx, s) / MHZ[c.chip] / 1000, 2)
    for s in SIZES:
        V[f"h_anim256_{s}"] = fmt(h5.cpb("anim-sha256-256-h5", s))
        V[f"h_t8256_{s}"] = fmt(h5.cpb("hctr2-t8-256-h5", s))
        V[f"h_ct32256_{s}"] = fmt(h5.cpb("hctr2-256-h5", s))
        V[f"h_sha3256_{s}"] = fmt(h5.cpb("anim-sha3-256-h5", s))
        V[f"h_b8256_{s}"] = fmt(h5.cpb("anim-sha3b8-256-h5", s))
        V[f"h_role256_{s}"] = r(h5.total("anim-sha3-256-h5", s) /
                                h5.total("anim-sha3b8-256-h5", s), 1)
        V[f"h_speedup256_table8_{s}"] = r(h5.total("hctr2-t8-256-h5", s) /
                                          h5.total("anim-sha256-256-h5", s), 1)
        V[f"h_speedup256_ct32_{s}"] = r(h5.total("hctr2-256-h5", s) /
                                        h5.total("anim-sha256-256-h5", s), 1)
    V["h_b8_vs_sha256_4096"] = r(h5.total("anim-sha256-h5", "4096") /
                                 h5.total("anim-sha3b8-h5", "4096"), 2)

    # robustness ranges
    say("== speed-up HCTR2 / Animagus-SHA256 over P=1..3 x profiles (min..max) ==")
    for c in chips:
        t = TAG[c.chip]
        for hm in HCTR2[c.chip]:
            rg = {s: speedups(c, hm, ANIM[c.chip], s) for s in SIZES}
            say(f"  {c.chip} {hm:14s}" + " ".join(f"{s}:{min(v):.2f}..{max(v):.2f}"
                                                 for s, v in rg.items()))
            for s in SIZES:
                V[f"{t}_rmin_{PV[hm]}_{s}"], V[f"{t}_rmax_{PV[hm]}_{s}"] = \
                    rng2(min(rg[s]), max(rg[s]))
    for c, a, b in ((h5, "anim-sha3-h5", "anim-sha3b8-h5"),):
        rg = {s: speedups(c, a, b, s) for s in SIZES}
        say(f"  stm32h553 role code (anim-sha3 / anim-sha3b8) " + " ".join(
            f"{s}:{min(v):.2f}..{max(v):.2f}" for s, v in rg.items()))
        V["h_role_min"], V["h_role_max"] = rng2(min(min(v) for v in rg.values()),
                                                max(max(v) for v in rg.values()))
        V["h_role_cmin"] = r(min(c.total(a, s) / c.total(b, s) for s in SIZES), 1)
        V["h_role_cmax"] = r(max(c.total(a, s) / c.total(b, s) for s in SIZES), 1)
    swr = [c.total(a, s) / c.total(b, s) for c, a, b in
           ((h5, "anim-sha3", "anim-sha3b8"), (cc, "anim-sha3-cc", "anim-sha3b8-cc"),
            (cc, "anim-sha3", "anim-sha3b8")) for s in SIZES]
    V["swrole_min"], V["swrole_max"] = rng2(min(swr), max(swr))
    V["swrole_pct"] = f"{math.ceil(1000 * (max(swr) - 1)) / 10:.1f}"

    # crossover lengths (P=2, central)
    for c in chips:
        t = TAG[c.chip]
        for hm in HCTR2[c.chip]:
            faster = [s for s in SIZES if c.total(ANIM[c.chip], s) < c.total(hm, s)]
            V[f"{t}_from_{PV[hm]}"] = faster[0] if faster else "--"
            say(f"  {c.chip}: Animagus-SHA256 faster than {hm} at lengths {faster}")

    # claims made in the text, checked over all timing variants
    def claim(text, ok):
        say(("  claim ok:   " if ok else "  CLAIM FAILS: ") + text)
        if not ok:
            V["claims_failed"] = V.get("claims_failed", 0) + 1

    def after(c, hm, s0):
        return [s for s in SIZES if int(s) >= s0]

    for c in chips:
        a = ANIM[c.chip]
        hs = HCTR2[c.chip]
        claim(f"{c.chip}: Animagus-SHA256 faster than every HCTR2 variant from 256 B, all "
              f"variants", all(min(speedups(c, hm, a, s)) > 1 for hm in hs
                               for s in SIZES if int(s) >= 256))
        claim(f"{c.chip}: HCTR2 with 8-bit tables faster at 32 B, all variants",
              max(speedups(c, hs[2], a, "32")) < 1)
        claim(f"{c.chip}: Animagus-SHA256 slower than AES-XTS at every length (P=2)",
              all(c.total(a, s) > c.total("xts" + ("-h5" if c is h5 else "-cc"), s)
                  for s in SIZES))
        claim(f"{c.chip}: Animagus-SHA3 (specified encoding) slower than every HCTR2 at every "
              f"length (P=2)", all(c.total("anim-sha3" + ("-h5" if c is h5 else "-cc"), s)
                                   > c.total(hm, s) for hm in hs for s in SIZES))
    for c in chips:
        claim(f"{c.chip}: full load/store rules: Animagus-SHA256 faster than every HCTR2 "
              f"variant from 256 B, all variants, encryption and decryption",
              all(c.total_full(hm, s, k, P, pf) > c.total_full(ANIM[c.chip], s, k, P, pf)
                  for hm in HCTR2[c.chip] for s in SIZES if int(s) >= 256
                  for k in (0, 1) for P, pf in c.variants()))
    ch = [100 * (c.total_full(m, s, k) / c.total(m, s, k) - 1)
          for c, rows in ((h5, H5 + H5_256), (cc, CC)) for m, _ in rows
          for s in SIZES for k in (0, 1)]
    V["full_min"], V["full_max"] = f"{min(ch):+.1f}", f"{max(ch):+.1f}"
    say(f"  full load/store rules: times of the speed tables change by {V['full_min']}% to "
        f"{V['full_max']}% (P=2, central)")
    claim("stm32h553: B8 faster than every HCTR2 variant from 256 B, all variants",
          all(min(speedups(h5, hm, "anim-sha3b8-h5", s)) > 1 for hm in HCTR2["stm32h553"]
              for s in SIZES if int(s) >= 256))
    claim("stm32h553: B8 faster than Animagus-SHA256 at every length (P=2)",
          all(h5.total("anim-sha3b8-h5", s) < h5.total("anim-sha256-h5", s) for s in SIZES))
    claim("stm32h553: Animagus-SHA256 faster than HCTR2 ct32 and table4 from the same "
          "length (P=2)", V["h_from_ct32"] == V["h_from_table4"])
    claim("stm32h553: specified encoding slower than B8 at every length, every variant",
          float(V["h_role_min"]) > 1)
    claim("software: the specified encoding costs 0 to 2% more than B8 (all software rows)",
          max(swr) < 1.02 and min(swr) >= 1)
    claim("stm32h553 AES-256: Animagus-SHA256 faster than HCTR2 table8 from 256 B (P=2)",
          all(h5.total("anim-sha256-256-h5", s) < h5.total("hctr2-t8-256-h5", s)
              for s in SIZES if int(s) >= 256))
    # memory
    for c in chips:
        sfx = "-h5" if c is h5 else "-cc"
        a = c.fp["anim-sha256" + sfx]
        claim(f"{c.chip}: Animagus-SHA256 uses less RAM than HCTR2 with 8-bit tables",
              a["ram"] < c.fp["hctr2-t8" + sfx]["ram"])
        claim(f"{c.chip}: Animagus-SHA256 needs more stack than every HCTR2",
              all(a["stack"] > c.fp[hm]["stack"] for hm in HCTR2[c.chip]))
    claim("stm32h553: Animagus-SHA256 flash below HCTR2 ct32, above table4 and table8",
          h5.fp["anim-sha256-h5"]["flash"] < h5.fp["hctr2-h5"]["flash"] and
          all(h5.fp["anim-sha256-h5"]["flash"] > h5.fp[x]["flash"]
              for x in ("hctr2-t4-h5", "hctr2-t8-h5")))

    # operation counts used in the text (STM32H553)
    for s in ("32", "4096"):
        n = h5.counts("anim-sha256-h5", s)
        nd = h5.counts("anim-sha256-h5", s, 1)
        V[f"h_aesblk_{s}"] = num(n["aes_blk"])
        V[f"h_keyload_{s}"] = num(n.get("aes_keyload", -1))
        V[f"h_keyload_dec_{s}"] = num(nd.get("aes_keyload", -1))
        V[f"h_prep_dec_{s}"] = num(nd["aes_prep"])
        V[f"h_hashpart_{s}"] = num(n["hash_blk"])
        hl = sum(n[p] * h5.values("anim-sha256-h5")[p] for p in n if p.startswith("hash_"))
        V[f"h_hashlat_{s}"] = num(hl)
        al = sum(n[p] * h5.values("anim-sha256-h5")[p] for p in ("aes_blk", "aes_prep",
                                                                 "aes_wait"))
        V[f"h_aeslat_{s}"] = num(al)
        V[f"h_total_{s}"] = num(h5.total("anim-sha256-h5", s))
        V[f"h_instr_{s}"] = num(h5.instructions("anim-sha256-h5", s))
        V[f"h_ipb_{s}"] = fmt(h5.instructions("anim-sha256-h5", s) / int(s))
        V[f"n_ipb_{s}"] = fmt(cc.instructions("anim-sha256-cc", s) / int(s))
        V[f"h_hwshare_{s}"] = r(100 * h5.hw("anim-sha256-h5", s, with_cache=False) /
                                h5.total("anim-sha256-h5", s), 0)
        n3 = h5.counts("anim-sha3b8-h5", s)
        V[f"h_b8hashlat_{s}"] = num(sum(n3[p] * h5.values("anim-sha3b8-h5")[p]
                                        for p in n3 if p.startswith("hash_")))
        for hm in ("hctr2-h5", "xts-h5"):
            nn = h5.counts(hm, s)
            nnd = h5.counts(hm, s, 1)
            key = hm.split("-")[0]
            V[f"h_{key}_keyload_{s}"] = num(nn.get("aes_keyload", -1))
            V[f"h_{key}_keyload_dec_{s}"] = num(nnd.get("aes_keyload", -1))
            V[f"h_{key}_prep_dec_{s}"] = num(nnd["aes_prep"])
        nc = cc.counts("anim-sha256-cc", s)
        V[f"n_aesops_{s}"] = num(nc["aes_op"])
        V[f"n_aesblk_{s}"] = num(nc["aes_blk"])
        V[f"n_hashops_{s}"] = num(nc["hash_op"])
        V[f"n_hashblk_{s}"] = num(nc["hash_blk"])
        V[f"h_misses_sha3_{s}"] = num(h5.counts("anim-sha3-h5", s)["icache"])
    V["h_cache_share_max"] = r(max(100 * h5.counts(m, s)["icache"] * h5.values(m)["icache"]
                                   / h5.total(m, s) for m, _ in H5 + H5_256 + SW
                                   for s in SIZES), 1)
    claim("stm32h553: Animagus encryption loads 6 AES keys per message, 5 with an empty tail",
          V["h_keyload_4096"] == "6" and V["h_keyload_32"] == "5")
    claim("stm32h553: Animagus decryption prepares 4 decryption keys per message",
          V["h_prep_dec_32"] == "4" and V["h_prep_dec_4096"] == "4")
    claim("stm32h553: HCTR2 encryption loads no key (kept), decryption 2 loads, 1 preparation",
          V["h_hctr2_keyload_4096"] == "0" and V["h_hctr2_keyload_dec_4096"] == "2"
          and V["h_hctr2_prep_dec_4096"] == "1")

    # primitives (STM32H553 and nRF52840, P=2, central)
    for c in chips:
        t = TAG[c.chip]
        for prim, key in (("prim-polyval-ct32", "pv_ct32"), ("prim-polyval-t4", "pv_table4"),
                          ("prim-polyval-t8", "pv_table8"), ("prim-keccak-bi32", "keccak"),
                          ("prim-sha256-block", "sw_sha256")):
            V[f"{t}_{key}"] = num(round(c.cpu(prim, next(iter(c.cyc[2][prim])))))
    for prim, key in (("prim-aes-h5", "aes_blk"), ("prim-aes-h5-ctr16", "aes_ctr"),
                      ("prim-aes-dec-h5", "aes_dec"), ("prim-hmac256-h5-49", "hmac256_49"),
                      ("prim-hmac3-h5-49", "hmac3_49"), ("prim-hmac3-sw-49", "hmac3sw_49")):
        V[f"h_prim_{key}"] = num(round(h5.total(prim, next(iter(h5.cyc[2][prim])))))
    # POLYVAL share of HCTR2 at 4096 B
    for c in chips:
        t = TAG[c.chip]
        for hm, prim in zip(HCTR2[c.chip], ("prim-polyval-ct32", "prim-polyval-t4",
                                             "prim-polyval-t8")):
            nb = 1 + 2 * -(-(4096 - 16) // 16)
            V[f"{t}_pvshare_{PV[hm]}_4096"] = r(100 * nb * c.cpu(prim, "16") /
                                                c.total(hm, "4096"), 0)
    # decryption vs encryption
    for c in chips:
        dv = [c.total(ANIM[c.chip], s, 1) / c.total(ANIM[c.chip], s, 0) - 1 for s in SIZES]
        V[f"{TAG[c.chip]}_anim_decdiff"] = r(100 * max(abs(x) for x in dv), 1)
        say(f"  decryption vs encryption {c.chip} Animagus-SHA256: "
            + " ".join(f"{100 * x:+.1f}%" for x in dv))
    # CPI range of the timing model
    cpi = [c.cpu(m, s, k, P) / c.instructions(m, s, k)
           for c, rows in ((h5, H5 + H5_256 + SW), (cc, CC + SW)) for m, _ in rows
           for s in SIZES for k in (0, 1) for P in (1, 2, 3)]
    V["cpi_min"], V["cpi_max"] = r(min(cpi), 2), r(max(cpi), 2)
    say(f"  cycles per instruction (model, P=1..3, all modes): {min(cpi):.2f}..{max(cpi):.2f}")
    # memory figures
    for c in chips:
        t = TAG[c.chip]
        for m, f in c.fp.items():
            key = m.replace("-", "_")
            for col in ("flash", "tables", "ctx", "stack", "ram"):
                V[f"{t}_fp_{key}_{col}"] = num(f[col])
            V[f"{t}_fp_{key}_setup_us"] = us(f["setup_est_cycles"] / MHZ[c.chip])
            V[f"{t}_fp_{key}_setup_ms"] = f"{f['setup_est_cycles'] / MHZ[c.chip] / 1000:.1f}"
    # key setup from the benchmark firmware (P=2, central)
    for c in chips:
        t = TAG[c.chip]
        for m in c.cyc[2]:
            if "setup" in c.cyc[2][m]:
                V[f"{t}_setup_{m.replace('-', '_')}_us"] = us(c.cyc[2][m]["setup"][0] /
                                                             MHZ[c.chip])
                V[f"{t}_setup_{m.replace('-', '_')}_ms"] = \
                    f"{c.cyc[2][m]['setup'][0] / MHZ[c.chip] / 1000:.2f}"
    # self-test counts
    for c in chips:
        t = TAG[c.chip]
        for name, key in (("emu_output.txt", "checks"),
                          ("emu_output_full_selftest.txt", "checks_full")):
            with open(os.path.join(c.res, name)) as f:
                mm = re.search(r"all passed \((\d+) checks", f.read())
            V[f"{t}_{key}"] = num(int(mm.group(1))) if mm else "??"
    with open(os.path.join(h5.res, "emu_model_tests.txt")) as f:
        mm = re.search(r"all (\d+) checks passed", f.read())
    V["h_model_checks"] = num(int(mm.group(1))) if mm else "??"
    for k in ("aes_op", "aes_blk", "hash_op", "hash_blk"):
        for p in PROFILES:
            V[f"prof_{p}_{k}"] = str(CC_PROFILES[p][k])

    # ---- outputs
    tables = {
        "SPEED_TABLE": speed_table(h5, cc, 0),
        "DEC_TABLE": speed_table(h5, cc, 1),
        "LATENCY_TABLE": latency_table(),
        "ROBUST_TABLE": robust_table(h5, cc),
        "ROLE_TABLE": role_table(h5, cc),
        "MEMORY_TABLE": memory_table(h5, cc),
    }
    for name, t in tables.items():
        with open(os.path.join(RES, f"table_mcu_{name.split('_')[0].lower()}.tex"), "w") as f:
            f.write(t)
    tpl = os.path.join(ROOT, "paper", "appendix_mcu.in.tex")
    if os.path.exists(tpl):
        with open(tpl) as f:
            text = f.read()
        for name, t in tables.items():
            text = text.replace(f"%%{name}%%\n", t)
        missing = sorted(set(re.findall(r"<<(\w+)>>", text)) - set(V))
        if missing:
            raise SystemExit(f"template fields without a value: {missing}")
        text = re.sub(r"<<(\w+)>>", lambda mo: V[mo.group(1)], text)
        with open(os.path.join(ROOT, "paper", "appendix_mcu.tex"), "w") as f:
            f.write("% GENERATED from appendix_mcu.in.tex by tools/make_tables.py\n" + text)
        say("wrote paper/appendix_mcu.tex")
    # README (tools/readme.in.md): the summary tables and a few values
    rt = os.path.join(ROOT, "tools", "readme.in.md")
    if os.path.exists(rt):
        with open(rt) as f:
            text = f.read()
        rows = []
        for c, lst, tag in ((h5, H5 + H5_256[3:4], "STM32H553"), (cc, CC, "nRF52840")):
            for m, label in lst:
                lab = re.sub(r"\$\^\\(dagger|ast)\$", "", label).replace("$", "")
                if m in ("xts-h5", "xts-cc"):
                    lab += " (reference)"
                if m in dict(H5_256):
                    lab += ", AES-256"
                if "sha3b8" in m:
                    lab = "Animagus (HMAC-SHA3-256), B8 (measurement)"
                bold = m in ("anim-sha256-h5", "anim-sha256-cc")
                lab = f"{tag} {lab}"
                cells = " | ".join(f"{c.cpb(m, s):.1f}" if c.cpb(m, s) < 1000
                                   else f"{c.cpb(m, s):.0f}" for s in SIZES)
                rows.append(f"| {'**' + lab + '**' if bold else lab} | {cells} |")
        text = text.replace("%%README_SPEED%%", "\n".join(rows))
        rows = []
        for c, lst, tag in ((h5, H5, "STM32H553"), (cc, CC[:-1], "nRF52840")):
            for m, label in lst:
                lab = re.sub(r"\$\^\\(dagger|ast)\$", "", label).replace("$", "")
                if "sha3b8" in m:
                    lab = "Animagus (HMAC-SHA3-256), B8 (measurement)"
                f = c.fp[m]
                rows.append(f"| {tag} {lab} | {f['flash']} | {f['tables']} | {f['ctx']} | "
                            f"{f['stack']} | {f['ram']} | "
                            f"{us(f['setup_est_cycles'] / MHZ[c.chip]).replace('{,}', ',')} |")
        text = text.replace("%%README_MEMORY%%", "\n".join(rows))
        text = re.sub(r"%%(\w+)%%", lambda mo: V[mo.group(1)], text)
        with open(os.path.join(ROOT, "README.md"), "w") as f:
            f.write(text)
        say("wrote README.md")
    with open(os.path.join(RES, "values.txt"), "w") as f:
        for k in sorted(V):
            f.write(f"{k} = {V[k]}\n")
    if V.get("claims_failed"):
        say(f"{V['claims_failed']} CLAIM(S) FAIL")
    print("\n".join(out))


if __name__ == "__main__":
    main()
