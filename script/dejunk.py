"""
IDA Python 9.1 script: static deobfuscation helper for two shell patterns.

Mode:
- Pure static scan, no debugger stepping required.
- Start from the function containing current cursor EA.
- Linear decode instruction-by-instruction from function start.
- Stop when encountering first byte 0xC3 (retn), or function end.

Patterns patched to NOP:
A) push reg; mov reg, imm; pushfq; <one insn>; popfq; jmp reg; <junk>; pop reg
B) push reg; lea reg, ...; lea reg, ...; jmp reg; <junk>; pop reg

Notes:
- "<junk>" is treated as exactly one byte between jmp and following pop.
- jmp and pop must use the same register.
"""

import ida_bytes
import ida_funcs
import ida_kernwin
import ida_ua
import idc


# ---- Tunables ----
VERBOSE = True
MAX_SCAN_INSNS = 2_000_000


def log(msg):
	if VERBOSE:
		print(msg)


def mnem(ea):
	return ida_ua.print_insn_mnem(ea).lower()


def get_op0_reg(insn):
	op0 = insn.ops[0]
	if op0.type == ida_ua.o_reg:
		return op0.reg
	return None


def ensure_code_and_decode(ea):
	flags = ida_bytes.get_flags(ea)
	if not ida_bytes.is_code(flags):
		idc.create_insn(ea)

	insn = ida_ua.insn_t()
	size = ida_ua.decode_insn(insn, ea)
	if size == 0:
		idc.create_insn(ea)
		size = ida_ua.decode_insn(insn, ea)
	if size == 0:
		return None
	return insn


def patch_nops(start_ea, end_ea_exclusive):
	if end_ea_exclusive <= start_ea:
		return
	for pea in range(start_ea, end_ea_exclusive):
		ida_bytes.patch_byte(pea, 0x90)
	log("[NOP] 0x%X - 0x%X" % (start_ea, end_ea_exclusive - 1))


def decode_entry(ea):
	insn = ensure_code_and_decode(ea)
	if insn is None:
		return None
	return {
		"ea": ea,
		"insn": insn,
		"mnem": mnem(ea),
		"size": insn.size,
		"reg0": get_op0_reg(insn),
	}


def is_mov_reg_imm(entry, reg):
	if entry["mnem"] != "mov":
		return False
	if entry["reg0"] != reg:
		return False
	return entry["insn"].ops[1].type == ida_ua.o_imm


def is_lea_to_reg(entry, reg):
	if entry["mnem"] != "lea":
		return False
	if entry["reg0"] != reg:
		return False
	op1 = entry["insn"].ops[1]
	return op1.type in (ida_ua.o_mem, ida_ua.o_displ, ida_ua.o_phrase)


def is_pushfq(entry):
	return entry["mnem"] in ("pushf", "pushfq")


def is_popfq(entry):
	return entry["mnem"] in ("popf", "popfq")


def is_jmp_reg(entry, reg):
	return entry["mnem"] == "jmp" and entry["reg0"] == reg


def is_pop_reg(entry, reg):
	return entry["mnem"] == "pop" and entry["reg0"] == reg


def is_candidate_push_start(ea, func_end):
	# Strict gate:
	# current must be push reg,
	# and next must be either mov reg,imm or lea reg,... (same reg)
	e0 = decode_entry(ea)
	if e0 is None or e0["mnem"] != "push" or e0["reg0"] is None:
		return False
	reg = e0["reg0"]

	next_ea = e0["ea"] + e0["size"]
	if next_ea >= func_end:
		return False

	e1 = decode_entry(next_ea)
	if e1 is None:
		return False

	return is_mov_reg_imm(e1, reg) or is_lea_to_reg(e1, reg)


def match_pattern_a_at(ea, func_end):
	# A) push reg; mov reg, imm; pushfq; one; popfq; jmp reg; junk; pop reg
	e0 = decode_entry(ea)
	if e0 is None or e0["mnem"] != "push" or e0["reg0"] is None:
		return None
	reg = e0["reg0"]

	e1_ea = e0["ea"] + e0["size"]
	e1 = decode_entry(e1_ea)
	if e1 is None or not is_mov_reg_imm(e1, reg):
		return None

	e2_ea = e1["ea"] + e1["size"]
	e2 = decode_entry(e2_ea)
	if e2 is None or not is_pushfq(e2):
		return None

	e3_ea = e2["ea"] + e2["size"]
	e3 = decode_entry(e3_ea)
	if e3 is None:
		return None

	e4_ea = e3["ea"] + e3["size"]
	e4 = decode_entry(e4_ea)
	if e4 is None or not is_popfq(e4):
		return None

	e5_ea = e4["ea"] + e4["size"]
	e5 = decode_entry(e5_ea)
	if e5 is None or not is_jmp_reg(e5, reg):
		return None

	junk_ea = e5["ea"] + e5["size"]
	e6_ea = junk_ea + 1
	if e6_ea >= func_end:
		return None

	e6 = decode_entry(e6_ea)
	if e6 is None or not is_pop_reg(e6, reg):
		return None

	end_excl = e6["ea"] + e6["size"]
	if end_excl > func_end:
		return None

	return (ea, end_excl, "A")


def match_pattern_b_at(ea, func_end):
	# B) push reg; lea reg,...; lea reg,...; jmp reg; junk; pop reg
	e0 = decode_entry(ea)
	if e0 is None or e0["mnem"] != "push" or e0["reg0"] is None:
		return None
	reg = e0["reg0"]

	e1_ea = e0["ea"] + e0["size"]
	e1 = decode_entry(e1_ea)
	if e1 is None or not is_lea_to_reg(e1, reg):
		return None

	e2_ea = e1["ea"] + e1["size"]
	e2 = decode_entry(e2_ea)
	if e2 is None or not is_lea_to_reg(e2, reg):
		return None

	e3_ea = e2["ea"] + e2["size"]
	e3 = decode_entry(e3_ea)
	if e3 is None or not is_jmp_reg(e3, reg):
		return None

	junk_ea = e3["ea"] + e3["size"]
	e4_ea = junk_ea + 1
	if e4_ea >= func_end:
		return None

	e4 = decode_entry(e4_ea)
	if e4 is None or not is_pop_reg(e4, reg):
		return None

	end_excl = e4["ea"] + e4["size"]
	if end_excl > func_end:
		return None

	return (ea, end_excl, "B")


def run_static_dejunk():
	start_ea = ida_kernwin.get_screen_ea()
	f = ida_funcs.get_func(start_ea)
	if f:
		func_start = f.start_ea
		func_end = f.end_ea
	else:
		ida_kernwin.msg("[dejunk] current EA is not in a function, asking manual range...\n")
		default_start = start_ea
		default_end = start_ea + 0x1000
		func_start = ida_kernwin.ask_addr(default_start, "Input deobfuscation range start EA")
		if func_start is None:
			raise RuntimeError("Canceled: start EA not provided.")
		func_end = ida_kernwin.ask_addr(default_end, "Input deobfuscation range end EA (exclusive)")
		if func_end is None:
			raise RuntimeError("Canceled: end EA not provided.")

		if func_end <= func_start:
			raise RuntimeError("Invalid range: end EA must be greater than start EA.")

	log("[START] function: 0x%X - 0x%X" % (func_start, func_end - 1))
	log("[MODE] static linear scan until first C3 or function end")

	ea = func_start
	scanned = 0
	patched = 0

	while ea < func_end and scanned < MAX_SCAN_INSNS:
		# Stop at first C3 as requested.
		if ida_bytes.get_byte(ea) == 0xC3:
			log("[STOP] hit C3 at 0x%X" % ea)
			break
        
		m = None
		if is_candidate_push_start(ea, func_end):
			try:
				m = match_pattern_a_at(ea, func_end)
			except Exception as e:
				log("[ERROR] pattern A match failed at 0x%X: %s" % (ea, e))
				m = None

			if m is None:
				try:
					m = match_pattern_b_at(ea, func_end)
				except Exception as e:
					log("[ERROR] pattern B match failed at 0x%X: %s" % (ea, e))
					m = None

		if m is not None:
			start_patch, end_patch, ptype = m
			patch_nops(start_patch, end_patch)
			patched += 1
			log("[MATCH] pattern %s at 0x%X" % (ptype, start_patch))
			ea = end_patch
			scanned += 1
			continue

		insn = ensure_code_and_decode(ea)
		if insn is None:
			ea += 1
		else:
			ea += insn.size
		scanned += 1

	if scanned >= MAX_SCAN_INSNS:
		log("[STOP] max scan count reached: %d" % MAX_SCAN_INSNS)

	log("[DONE] scanned=%d, patched=%d" % (scanned, patched))


if __name__ == "__main__":
	try:
		run_static_dejunk()
	except Exception as e:
		ida_kernwin.warning("dejunk failed: %s" % e)
		raise
