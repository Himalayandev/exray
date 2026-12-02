"""Capstone x86/x64 entry-point disassembler with control-flow tagging."""

from __future__ import annotations

from typing import Any

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

_MAX_EP_BYTES = 200
_MAX_INSTRUCTIONS = 45

_BRANCH_MNEMONICS = {
    "jmp",
    "je",
    "jne",
    "jz",
    "jnz",
    "ja",
    "jae",
    "jb",
    "jbe",
    "jg",
    "jge",
    "jl",
    "jle",
    "jo",
    "jno",
    "js",
    "jns",
    "jp",
    "jnp",
    "jcxz",
    "jecxz",
    "jrcxz",
    "loop",
    "loope",
    "loopne",
}

_TRAP_MNEMONICS = {"int", "int3", "int1", "into", "ud2", "syscall", "sysenter"}
_RET_MNEMONICS = {"ret", "retn", "retf", "iret", "iretd", "iretq"}


def _classify_instruction(mnemonic: str) -> str:
    """Tag notable control-flow instructions for quick analyst scanning."""
    m = mnemonic.lower()
    if m == "call":
        return "CALL"
    if m in _BRANCH_MNEMONICS:
        return "BRANCH"
    if m in _TRAP_MNEMONICS:
        return "INT/TRAP"
    if m in _RET_MNEMONICS:
        return "RET"
    return ""


def disassemble_entry_point(
    pe: pefile.PE,
    file_bytes: bytes,
    max_bytes: int = _MAX_EP_BYTES,
    max_instructions: int = _MAX_INSTRUCTIONS,
) -> dict[str, Any]:
    """Disassemble up to 45 x86/x64 instructions starting at AddressOfEntryPoint."""
    optional = pe.OPTIONAL_HEADER
    ep_rva = int(optional.AddressOfEntryPoint)
    image_base = int(optional.ImageBase)
    magic = int(optional.Magic)

    if magic == 0x20B:
        mode = CS_MODE_64
        mode_label = "x86-64 (CS_MODE_64)"
        is_64bit = True
    elif magic == 0x10B:
        mode = CS_MODE_32
        mode_label = "x86-32 (CS_MODE_32)"
        is_64bit = False
    else:
        return {
            "available": False,
            "reason": f"Unsupported PE OptionalHeader Magic 0x{magic:04x} for x86 disassembly.",
            "ep_rva": f"0x{ep_rva:08x}",
            "ep_va": None,
            "mode": "Unsupported",
            "instructions": [],
        }

    if ep_rva == 0:
        return {
            "available": False,
            "reason": "AddressOfEntryPoint is 0x00000000 (e.g., resource-only DLL or stripped EP).",
            "ep_rva": "0x00000000",
            "ep_va": f"0x{image_base:016x}" if is_64bit else f"0x{image_base:08x}",
            "mode": mode_label,
            "instructions": [],
        }

    try:
        ep_offset = pe.get_offset_from_rva(ep_rva)
    except pefile.PEFormatError as exc:
        return {
            "available": False,
            "reason": f"Entry point RVA 0x{ep_rva:08x} is unmapped in file sections ({exc}).",
            "ep_rva": f"0x{ep_rva:08x}",
            "ep_va": f"0x{image_base + ep_rva:016x}" if is_64bit else f"0x{image_base + ep_rva:08x}",
            "mode": mode_label,
            "instructions": [],
        }

    if ep_offset < 0 or ep_offset >= len(file_bytes):
        return {
            "available": False,
            "reason": f"Resolved entry point file offset 0x{ep_offset:x} lies outside file bounds.",
            "ep_rva": f"0x{ep_rva:08x}",
            "ep_va": f"0x{image_base + ep_rva:016x}" if is_64bit else f"0x{image_base + ep_rva:08x}",
            "mode": mode_label,
            "instructions": [],
        }

    code_slice = file_bytes[ep_offset : ep_offset + max_bytes]
    va_base = image_base + ep_rva

    md = Cs(CS_ARCH_X86, mode)
    instructions: list[dict[str, Any]] = []
    for insn in md.disasm(code_slice, va_base):
        raw_hex = " ".join(f"{b:02X}" for b in insn.bytes)
        addr_fmt = f"0x{insn.address:016x}" if is_64bit else f"0x{insn.address:08x}"
        instructions.append(
            {
                "address": addr_fmt,
                "bytes": raw_hex,
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
                "tag": _classify_instruction(insn.mnemonic),
            }
        )
        if len(instructions) >= max_instructions:
            break

    return {
        "available": len(instructions) > 0,
        "reason": None if instructions else "No valid instructions decoded at entry point.",
        "ep_rva": f"0x{ep_rva:08x}",
        "ep_va": f"0x{va_base:016x}" if is_64bit else f"0x{va_base:08x}",
        "ep_file_offset": f"0x{ep_offset:08x}",
        "mode": mode_label,
        "instructions": instructions,
    }
