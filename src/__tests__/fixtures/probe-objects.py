"""Synthetic ground-truth object files for verify_string_usage.

usage: python3 probe-objects.py <out> <coff-amd64|coff-i386|coff-arm64|elf-x86_64>

Each object's code loads PROBE_OBJ_LIVE_... through a relocation against its read-only data
section, and PROBE_OBJ_DEAD_... sits in the same section with no reference. The dead string
comes first, so the live one sits at a non-zero offset and resolving it depends on the
relocation's addend: a tool that drops the addend credits the dead string instead. Object
files are unlinked, so the code holds only the offset that the relocation completes.
Building them here keeps the golden test free of a cross compiler and of any private sample.

Contains NO private data; safe to commit.
"""
import struct
import sys

out, kind = sys.argv[1], sys.argv[2]
LIVE = b"PROBE_OBJ_LIVE_STRING_0001\0"
DEAD = b"PROBE_OBJ_DEAD_STRING_0001\0"
RODATA = DEAD + LIVE


def coff(machine, text, relocs):
    """COFF object: .text, .rdata, and relocations against the .rdata section symbol (index 1)."""
    text_off = 20 + 40 * 2
    rdata_off = text_off + len(text)
    reloc_off = rdata_off + len(RODATA)
    sym_off = reloc_off + 10 * len(relocs)

    def sym(name, value, section, typ, cls):
        return name.ljust(8, b"\0") + struct.pack("<IhHBB", value, section, typ, cls, 0)

    syms = [sym(b".text", 0, 1, 0, 3), sym(b".rdata", 0, 2, 0, 3), sym(b"main", 0, 1, 0x20, 2)]
    return (
        struct.pack("<HHIIIHH", machine, 2, 0, sym_off, len(syms), 0, 0)
        + struct.pack("<8sIIIIIIHHI", b".text", 0, 0, len(text), text_off, reloc_off, 0, len(relocs), 0, 0x60500020)
        + struct.pack("<8sIIIIIIHHI", b".rdata", 0, 0, len(RODATA), rdata_off, 0, 0, 0, 0, 0x40500040)
        + text
        + RODATA
        + b"".join(struct.pack("<IIH", o, 1, t) for o, t in relocs)
        + b"".join(syms)
        + struct.pack("<I", 4)
    )


def elf_x86_64():
    """ELF64 relocatable: lea rdi, [rip+0] with R_X86_64_PC32 against .rodata + the live string."""
    text = b"\x48\x8d\x3d\x00\x00\x00\x00\xc3"
    shstr = b"\0.text\0.rodata\0.rela.text\0.symtab\0.strtab\0.shstrtab\0"
    strtab = b"\0main\0"

    def name(n):
        return shstr.index(n + b"\0")

    def esym(nm, info, shndx, size=0):
        return struct.pack("<IBBHQQ", nm, info, 0, shndx, 0, size)

    symtab = esym(0, 0, 0) + esym(0, 3, 1) + esym(0, 3, 2) + esym(1, 0x12, 1, len(text))
    rela = struct.pack("<QQq", 3, (2 << 32) | 2, len(DEAD) - 4)
    body = [text, RODATA, rela, symtab, strtab, shstr]
    offs, cur = [], 64
    for b in body:
        cur = (cur + 7) & ~7
        offs.append(cur)
        cur += len(b)
    shoff = (cur + 7) & ~7

    def sh(nm, typ, flags, offset, size, link=0, info=0, align=1, entsize=0):
        return struct.pack("<IIQQQQIIQQ", nm, typ, flags, 0, offset, size, link, info, align, entsize)

    shdrs = [
        sh(0, 0, 0, 0, 0),
        sh(name(b".text"), 1, 6, offs[0], len(text), align=16),
        sh(name(b".rodata"), 1, 2, offs[1], len(RODATA)),
        sh(name(b".rela.text"), 4, 0x40, offs[2], len(rela), link=4, info=1, align=8, entsize=24),
        sh(name(b".symtab"), 2, 0, offs[3], len(symtab), link=5, info=3, align=8, entsize=24),
        sh(name(b".strtab"), 3, 0, offs[4], len(strtab)),
        sh(name(b".shstrtab"), 3, 0, offs[5], len(shstr)),
    ]
    ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8 + struct.pack(
        "<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(shdrs), 6
    )
    blob = bytearray(ehdr)
    for o, b in zip(offs, body):
        blob += b"\0" * (o - len(blob)) + b
    blob += b"\0" * (shoff - len(blob)) + b"".join(shdrs)
    return bytes(blob)


if kind == "coff-amd64":
    # lea rcx, [rip+N] ; ret  -> IMAGE_REL_AMD64_REL32 at offset 3, addend N in the instruction
    data = coff(0x8664, b"\x48\x8d\x0d" + struct.pack("<i", len(DEAD)) + b"\xc3", [(3, 0x0004)])
elif kind == "coff-i386":
    # mov ecx, N ; ret  -> IMAGE_REL_I386_DIR32 at offset 1, addend N in the instruction
    data = coff(0x14C, b"\xb9" + struct.pack("<I", len(DEAD)) + b"\xc3", [(1, 0x0006)])
elif kind == "coff-arm64":
    # adrp x0, 0 ; add x0, x0, #N ; ret  -> PAGEBASE_REL21 and PAGEOFFSET_12A (addend in the add)
    data = coff(0xAA64, struct.pack("<III", 0x90000000, 0x91000000 | (len(DEAD) << 10), 0xD65F03C0), [(0, 0x0004), (4, 0x0006)])
elif kind == "elf-x86_64":
    data = elf_x86_64()
else:
    sys.exit(f"unknown kind: {kind}")
open(out, "wb").write(data)
