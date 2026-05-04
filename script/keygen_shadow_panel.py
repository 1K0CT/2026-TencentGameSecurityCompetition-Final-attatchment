from __future__ import annotations

import argparse
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import pefile

MASK64 = 0xFFFFFFFFFFFFFFFF


@dataclass(frozen=True)
class Pattern:
    vendor: str
    min_build: int
    max_build: int
    to_match: bytes
    mask: str
    trampoline_bias: int
    name: str


PATTERNS: tuple[Pattern, ...] = (
    Pattern(
        vendor="intel",
        min_build=0x585D,
        max_build=0xFFFFFFFF,
        to_match=bytes.fromhex(
            "66 83 FE 01 75 0A E8 00 00 00 00 48 8B 4C 24 00 FB 8B D6 0B 54 24 00 E8 00 00 00 00 E9"
        ),
        mask="xxxxxxx????xxxx?xxxxxx?x????x",
        trampoline_bias=0x17,
        name="22621+",
    ),
    Pattern(
        vendor="intel",
        min_build=0x4A61,
        max_build=0x585C,
        to_match=bytes.fromhex(
            "65 C6 04 25 6D 00 00 00 00 48 8B 4C 24 00 48 8B 54 24 00 E8 00 00 00 00 E9"
        ),
        mask="xxxxxxxxxxxxx?xxxx?x????x",
        trampoline_bias=0x13,
        name="19041-22620",
    ),
    Pattern(
        vendor="intel",
        min_build=0x4563,
        max_build=0x4A60,
        to_match=bytes.fromhex(
            "48 8B 4C 24 00 EB 07 E8 00 00 00 00 EB F2 48 8B 54 24 00 E8 00 00 00 00 E9"
        ),
        mask="xxxx?xxx????xxxxxx?x????x",
        trampoline_bias=0x13,
        name="17763-19040",
    ),
    Pattern(
        vendor="intel",
        min_build=0x42EE,
        max_build=0x4562,
        to_match=bytes.fromhex(
            "F2 80 3D FC 12 46 00 00 0F 84 00 00 00 00 48 8B 54 24 00 E8 00 00 00 00 E9"
        ),
        mask="xxxxxxx?xx????xxxx?x????x",
        trampoline_bias=0x13,
        name="17134-17762",
    ),
    Pattern(
        vendor="intel",
        min_build=0x295A,
        max_build=0x42ED,
        to_match=bytes.fromhex(
            "D0 80 00 00 00 00 00 00 0F 84 00 00 00 00 48 8B 54 24 00 E8 00 00 00 00 E9"
        ),
        mask="xx????x?xx????xxxx?x????x",
        trampoline_bias=0x13,
        name="10586-17133",
    ),
    Pattern(
        vendor="intel",
        min_build=0x2800,
        max_build=0x2959,
        to_match=bytes.fromhex(
            "60 C0 0F 29 68 D0 80 3D 7E AF 49 00 01 0F 84 00 00 00 00 E8 00 00 00 00 E9"
        ),
        mask="xxxxxxxxxxxxxxx????x????x",
        trampoline_bias=0x13,
        name="10240-10585",
    ),
    Pattern(
        vendor="amd",
        min_build=0x2800,
        max_build=0x4A61,
        to_match=bytes.fromhex("E8 00 00 00 00 48 89 04 24 E9"),
        mask="x????xxxxx",
        trampoline_bias=0x0,
        name="AMD-Generic",
    ),
)


def rol64(value: int, bits: int) -> int:
    value &= MASK64
    return ((value << bits) | (value >> (64 - bits))) & MASK64


def compute_pair(q500: int, q508: int) -> tuple[int, int]:
    # Mirrors hidden.sys!sub_1000 exactly.
    n1 = 0x9E3779B97F4A7C15
    n2 = 0x40A7B892E31B1A47

    v8 = (n1 * rol64(q508 ^ 0x4859504552564D58, 13) + (q500 ^ 0x5348414430574E54)) & MASK64
    v9 = ((((rol64(v8, 29) - n2) & MASK64) ^ q508 ^ 0x4859504552564D58) >> 17) ^ v8
    v9 &= MASK64
    v10 = (((v9 << 7) & MASK64) + (((rol64(v8, 29) - n2) & MASK64) ^ q508 ^ 0x4859504552564D58)) & MASK64

    cur_a = v9
    cur_b = v10
    for _ in range(6):
        nxt_a = (n1 * rol64(cur_b, 13) + cur_a) & MASK64
        nxt_b = (((rol64(nxt_a, 29) - n2) & MASK64) ^ cur_b) & MASK64
        cur_a = ((nxt_b >> 17) ^ nxt_a) & MASK64
        cur_b = (((cur_a << 7) & MASK64) + nxt_b) & MASK64

    v30 = (n1 * rol64(cur_b, 13) + cur_a) & MASK64
    v31 = (((rol64(v30, 29) - n2) & MASK64) ^ cur_b) & MASK64
    v32 = ((v31 >> 17) ^ v30) & MASK64
    v33 = (((v32 << 7) & MASK64) + v31) & MASK64
    return v32, v33


def get_build(default: int | None) -> int:
    if default is not None:
        return default
    if not hasattr(sys, "getwindowsversion"):
        raise RuntimeError("current Python runtime is not on Windows; pass --build explicitly")
    return sys.getwindowsversion().build


def detect_cpu_vendor(explicit: str | None = None) -> str:
    if explicit is not None:
        vendor = explicit.strip().lower()
        if vendor not in {"intel", "amd"}:
            raise RuntimeError(f"unsupported --cpu value: {explicit}")
        return vendor

    try:
        out = subprocess.check_output(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Manufacturer)",
            ],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        lower = out.lower()
        if "intel" in lower:
            return "intel"
        if "amd" in lower:
            return "amd"
    except Exception:
        pass

    proc_ident = os.environ.get("PROCESSOR_IDENTIFIER", "").lower()
    if "intel" in proc_ident:
        return "intel"
    if "amd" in proc_ident:
        return "amd"

    raise RuntimeError("failed to detect current CPU vendor; pass --cpu intel|amd explicitly")


def pick_pattern(vendor: str, build: int) -> Pattern:
    for pattern in PATTERNS:
        if pattern.vendor == vendor and pattern.min_build <= build <= pattern.max_build:
            return pattern
    raise RuntimeError(f"unsupported combination: vendor={vendor}, build={build}")


def match_mask(data: bytes, offset: int, pattern: Pattern) -> bool:
    for idx, mask_ch in enumerate(pattern.mask):
        if mask_ch == "x" and data[offset + idx] != pattern.to_match[idx]:
            return False
    return True


def find_pattern_offsets(data: bytes, pattern: Pattern) -> list[int]:
    out: list[int] = []
    plen = len(pattern.to_match)
    for off in range(0, len(data) - plen + 1):
        if match_mask(data, off, pattern):
            out.append(off)
    return out


def module_candidates(explicit: Path | None, vendor: str) -> Iterable[Path]:
    if explicit is not None:
        yield explicit
        return

    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    system32 = system_root / "System32"
    module_name = "hvix64.exe" if vendor == "intel" else "hvax64.exe"
    system_candidate = system32 / module_name
    if system_candidate.exists():
        yield system_candidate

    local_candidate = Path(r".\analyse") / module_name
    if local_candidate.exists():
        yield local_candidate


def locate_handler_page(module_path: Path, pattern: Pattern) -> tuple[int, int, int, int, int]:
    pe = pefile.PE(str(module_path), fast_load=False)
    data = module_path.read_bytes()
    matches = find_pattern_offsets(data, pattern)
    if not matches:
        raise RuntimeError(f"no matches for pattern {pattern.name} in {module_path}")
    if len(matches) != 1:
        raise RuntimeError(f"expected 1 match for pattern {pattern.name} in {module_path}, got {len(matches)}")

    match_off = matches[0]
    match_rva = pe.get_rva_from_offset(match_off)
    insn_rva = match_rva + pattern.trampoline_bias
    insn_off = pe.get_offset_from_rva(insn_rva)

    if data[insn_off] != 0xE8:
        raise RuntimeError(f"expected CALL rel32 at RVA 0x{insn_rva:X}, got 0x{data[insn_off]:02X}")

    rel = int.from_bytes(data[insn_off + 1 : insn_off + 5], "little", signed=True)
    target_rva = (insn_rva + 5 + rel) & MASK64
    page_rva = target_rva & ~0xFFF

    q500_off = pe.get_offset_from_rva(page_rva + 0x500)
    q508_off = pe.get_offset_from_rva(page_rva + 0x508)
    q500 = int.from_bytes(data[q500_off : q500_off + 8], "little")
    q508 = int.from_bytes(data[q508_off : q508_off + 8], "little")
    return match_rva, insn_rva, target_rva, q500, q508


def generate_password(q500: int, q508: int) -> tuple[int, int, str]:
    # hidden.sys!hook -> hidden.sys!check passes:
    #   first compare  <- RDX / f16hex = v32
    #   second compare <- RBX / l16hex = v33
    # user input string is therefore l16hex || f16hex = v33 || v32
    v32, v33 = compute_pair(q500, q508)
    password = f"{v32:016X}{v33:016X}"
    return v32, v33, password


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Static keygen for shadow_panel.exe using hvix64/hvax64 on disk."
    )
    parser.add_argument("--build", type=lambda x: int(x, 0), help="Windows build number (default: current OS build)")
    parser.add_argument("--cpu", help="Force CPU vendor: intel or amd")
    parser.add_argument("--module", type=Path, help="Explicit path to hvix64.exe / hvax64.exe")
    parser.add_argument("--q500", type=lambda x: int(x, 0), help="Override qword at handler page +0x500")
    parser.add_argument("--q508", type=lambda x: int(x, 0), help="Override qword at handler page +0x508")
    args = parser.parse_args()

    if args.q500 is not None and args.q508 is not None:
        q500, q508 = args.q500, args.q508
        module_path = None
        pattern = None
        match_rva = insn_rva = target_rva = None
        vendor = None
    else:
        build = get_build(args.build)
        vendor = detect_cpu_vendor(args.cpu)
        pattern = pick_pattern(vendor, build)

        last_error: Exception | None = None
        module_path = None
        match_rva = insn_rva = target_rva = None
        q500 = q508 = 0
        for candidate in module_candidates(args.module, vendor):
            try:
                match_rva, insn_rva, target_rva, q500, q508 = locate_handler_page(candidate, pattern)
                module_path = candidate
                break
            except Exception as exc:  # noqa: BLE001
                last_error = exc

        if module_path is None:
            raise SystemExit(f"failed to locate handler page: {last_error}")

    v32, v33, password = generate_password(q500, q508)

    if module_path is not None and pattern is not None:
        print(f"cpu_vendor     = {vendor}")
        print(f"module         = {module_path}")
        print(f"pattern        = {pattern.name}")
        print(f"match_rva      = 0x{match_rva:X}")
        print(f"call_rva       = 0x{insn_rva:X}")
        print(f"target_rva     = 0x{target_rva:X}")
        print(f"target_page    = 0x{target_rva & ~0xFFF:X}")
    print(f"q500           = 0x{q500:016X}")
    print(f"q508           = 0x{q508:016X}")
    print(f"expected RDX   = 0x{v32:016X}")
    print(f"expected RBX   = 0x{v33:016X}")
    print(password)


if __name__ == "__main__":
    main()
