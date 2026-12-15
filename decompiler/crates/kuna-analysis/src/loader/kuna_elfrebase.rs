//! (kuna `--image-base`) Load a position-independent ELF at a chosen base.
//!
//! kuna maps an ELF at its link-time addresses, so a PIE or shared object linked
//! at 0 is decompiled at 0. Another tool working on the same file may have
//! loaded it elsewhere: angr/cle maps such an object at `0x400000`, Ghidra at
//! `0x100000`. To compare addresses with that tool, kuna has to use the same
//! address space.
//!
//! The analysis tier parses the file itself in a hundred places, so the rebase is
//! applied to the INPUT bytes, as [`super::kuna_relocrebase`] does for a `.o`.
//! It works like a prelinker: every field that holds an image address is
//! shifted by `delta = base - lowest PT_LOAD p_vaddr`. That covers the ELF header
//! entry point, the program and section headers, the `.symtab`/`.dynsym` values,
//! the pointer tags of `.dynamic`, the dynamic relocations (`r_offset`, plus the
//! addend or stored word of a relative one, and the lazy PLT word of a jump
//! slot), the `DT_RELR` table and its slots, and the MIPS primary GOT, which
//! the run-time loader relocates without relocation records. Code needs no
//! patch, because a PIE addresses itself PC-relatively or through those slots.
//!
//! Only `ET_DYN` moves. An `ET_EXEC` has absolute addresses in its code that
//! nothing records, and an `ET_REL` is already laid out at
//! [`super::reloc_object::RELOC_BASE`]. Both are returned unchanged, with a note.
//!
//! DWARF is re-encoded at the new base with gimli's writer (`dwarf` below); if
//! gimli cannot convert it, or it is compressed, the `.debug_*` sections are
//! emptied instead.
//!
//! shortcut: the conversion keeps what kuna's DWARF pass reads. Split-DWARF
//! skeleton links, `.debug_types` type units and `DW_AT_macros` targets do not
//! survive it; kuna reads none of them. `.gnu_debugdata`, Android APS2-packed
//! relocations (`DT_ANDROID_REL`/`RELA`), MIPS `.reginfo` `ri_gp_value` and MIPS
//! `R_MIPS_REL32` records against global symbols in secondary GOTs are not
//! shifted. Upgrade when one of them produces wrong addresses on a real input.

use std::collections::HashSet;

use super::elf_shdr::{read_uint, write_uint};

const ET_DYN: u64 = 3;
const PT_LOAD: u64 = 1;
const PT_DYNAMIC: u64 = 2;
const PT_GNU_STACK: u64 = 0x6474_e551;
const SHF_ALLOC: u64 = 0x2;
const SHT_SYMTAB: u64 = 2;
const SHT_DYNAMIC: u64 = 6;
const SHT_DYNSYM: u64 = 11;
const SHN_UNDEF: u64 = 0;
const SHN_ABS: u64 = 0xfff1;
const SHN_COMMON: u64 = 0xfff2;
const STT_TLS: u64 = 6;

const EM_386: u64 = 3;
const EM_MIPS: u64 = 8;
const EM_PPC: u64 = 20;
const EM_PPC64: u64 = 21;
const EM_S390: u64 = 22;
const EM_ARM: u64 = 40;
const EM_SH: u64 = 42;
const EM_SPARCV9: u64 = 43;
const EM_X86_64: u64 = 62;
const EM_AARCH64: u64 = 183;
const EM_RISCV: u64 = 243;
const EM_LOONGARCH: u64 = 258;

const DT_NULL: u64 = 0;
const DT_PLTRELSZ: u64 = 2;
const DT_PLTGOT: u64 = 3;
const DT_HASH: u64 = 4;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_RELENT: u64 = 19;
const DT_PLTREL: u64 = 20;
const DT_JMPREL: u64 = 23;
const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;
const DT_ANDROID_RELR: u64 = 0x6fff_e000;
const DT_ANDROID_RELRSZ: u64 = 0x6fff_e001;
const DT_GNU_HASH: u64 = 0x6fff_fef5;
const DT_MIPS_LOCAL_GOTNO: u64 = 0x7000_000a;
const DT_MIPS_SYMTABNO: u64 = 0x7000_0011;
const DT_MIPS_GOTSYM: u64 = 0x7000_0013;

/// `.dynamic` tags whose value is an image address (`d_ptr`). The processor
/// range `0x7000_0000..` is per machine, see [`machine_ptr_tag`].
const PTR_TAGS: &[u64] = &[
    DT_PLTGOT, DT_HASH, 5 /* STRTAB */, DT_SYMTAB, DT_RELA, 12 /* INIT */, 13 /* FINI */,
    DT_REL, DT_JMPREL, 25 /* INIT_ARRAY */, 26 /* FINI_ARRAY */, 32 /* PREINIT_ARRAY */,
    DT_RELR, DT_ANDROID_RELR, DT_GNU_HASH, 0x6fff_fef6 /* TLSDESC_PLT */, 0x6fff_fef7 /* TLSDESC_GOT */,
    0x6fff_fef8 /* GNU_CONFLICT */, 0x6fff_fef9 /* GNU_LIBLIST */, 0x6fff_fff0 /* VERSYM */,
    0x6fff_fffc /* VERDEF */, 0x6fff_fffe /* VERNEED */,
];

fn machine_ptr_tag(machine: u64, tag: u64) -> bool {
    match machine {
        // BASE_ADDRESS, CONFLICT, LIBLIST, RLD_MAP, PLTGOT, XHASH (RLD_MAP_REL is PC-relative).
        EM_MIPS => matches!(tag, 0x7000_0006 | 0x7000_0008 | 0x7000_0009 | 0x7000_0016 | 0x7000_0032 | 0x7000_0036),
        // DT_PPC_GOT / DT_PPC64_GLINK.
        EM_PPC | EM_PPC64 => tag == 0x7000_0000,
        _ => false,
    }
}

/// `(relative, irelative, jump_slot)` relocation types for `machine`. A jump
/// slot's stored word is a link-time PLT address only on the machines listed
/// with one.
fn reloc_types(machine: u64) -> (&'static [u32], Option<u32>) {
    use object::elf as e;
    match machine {
        EM_X86_64 => (&[e::R_X86_64_RELATIVE, e::R_X86_64_IRELATIVE, e::R_X86_64_RELATIVE64], Some(e::R_X86_64_JUMP_SLOT)),
        EM_386 => (&[e::R_386_RELATIVE, e::R_386_IRELATIVE], Some(e::R_386_JMP_SLOT)),
        EM_ARM => (&[e::R_ARM_RELATIVE, e::R_ARM_IRELATIVE], Some(e::R_ARM_JUMP_SLOT)),
        EM_AARCH64 => (&[e::R_AARCH64_RELATIVE, e::R_AARCH64_IRELATIVE], Some(e::R_AARCH64_JUMP_SLOT)),
        EM_RISCV => (&[e::R_RISCV_RELATIVE, e::R_RISCV_IRELATIVE], Some(e::R_RISCV_JUMP_SLOT)),
        EM_LOONGARCH => (&[e::R_LARCH_RELATIVE, e::R_LARCH_IRELATIVE], Some(e::R_LARCH_JUMP_SLOT)),
        EM_MIPS => (&[], Some(e::R_MIPS_JUMP_SLOT)),
        EM_PPC => (&[e::R_PPC_RELATIVE, e::R_PPC_IRELATIVE], None),
        EM_PPC64 => (&[e::R_PPC64_RELATIVE, e::R_PPC64_IRELATIVE], None),
        EM_S390 => (&[e::R_390_RELATIVE, e::R_390_IRELATIVE], None),
        EM_SPARCV9 | 2 | 18 => (&[e::R_SPARC_RELATIVE, e::R_SPARC_IRELATIVE], None),
        EM_SH => (&[e::R_SH_RELATIVE], None),
        _ => (&[], None),
    }
}

/// Field offsets and widths for one ELF class.
struct Class {
    w: usize,
    entry: usize,
    phoff: usize,
    shoff: usize,
    phentsize: usize,
    phnum: usize,
    shentsize: usize,
    shnum: usize,
    p_vaddr: usize,
    p_paddr: usize,
    p_offset: usize,
    p_filesz: usize,
    p_memsz: usize,
    p_align: usize,
    sh_flags: usize,
    sh_addr: usize,
    sh_offset: usize,
    sh_size: usize,
    st_value: usize,
    st_info: usize,
    st_shndx: usize,
    sym_size: u64,
}

const C32: Class = Class {
    w: 4, entry: 24, phoff: 28, shoff: 32, phentsize: 42, phnum: 44, shentsize: 46, shnum: 48,
    p_offset: 4, p_vaddr: 8, p_paddr: 12, p_filesz: 16, p_memsz: 20, p_align: 28,
    sh_flags: 8, sh_addr: 12, sh_offset: 16, sh_size: 20,
    st_value: 4, st_info: 12, st_shndx: 14, sym_size: 16,
};

const C64: Class = Class {
    w: 8, entry: 24, phoff: 32, shoff: 40, phentsize: 54, phnum: 56, shentsize: 58, shnum: 60,
    p_offset: 8, p_vaddr: 16, p_paddr: 24, p_filesz: 32, p_memsz: 40, p_align: 48,
    sh_flags: 8, sh_addr: 16, sh_offset: 24, sh_size: 32,
    st_value: 8, st_info: 4, st_shndx: 6, sym_size: 24,
};

/// The rebase in progress: reads come from the original bytes, writes go to the
/// copy, and each word is shifted at most once.
struct Rebase<'a> {
    src: &'a [u8],
    out: Vec<u8>,
    c: &'static Class,
    le: bool,
    machine: u64,
    delta: u64,
    /// `(p_vaddr, p_offset, p_filesz)` of every `PT_LOAD`, pre-shift.
    loads: Vec<(u64, u64, u64)>,
    done: HashSet<usize>,
    words: usize,
}

impl Rebase<'_> {
    fn rd(&self, off: usize, w: usize) -> u64 {
        read_uint(self.src, off, w, self.le)
    }
    fn mask(&self) -> u64 {
        if self.c.w == 8 { u64::MAX } else { u32::MAX as u64 }
    }
    /// Shift the `w`-byte field at `off` by delta, once.
    fn shift(&mut self, off: usize, w: usize) {
        if off.saturating_add(w) > self.src.len() || !self.done.insert(off) {
            return;
        }
        let v = self.rd(off, w).wrapping_add(self.delta) & self.mask();
        write_uint(&mut self.out, off, w, self.le, v);
        self.words += 1;
    }
    /// The file offset holding pre-shift address `va`, if a `PT_LOAD` backs it.
    fn offset_of(&self, va: u64, len: u64) -> Option<usize> {
        self.loads.iter().find_map(|&(vaddr, off, filesz)| {
            let rel = va.checked_sub(vaddr)?;
            let at = usize::try_from(off.checked_add(rel)?).ok()?;
            let in_file = at.checked_add(usize::try_from(len).ok()?)? <= self.src.len();
            (rel.checked_add(len)? <= filesz && in_file).then_some(at)
        })
    }
}

/// Rebase `bytes` so its lowest `PT_LOAD` sits at `base`. Returns the input
/// unchanged with a note when it is not a position-independent ELF or `base` is
/// where it already is. The note says what was done either way.
pub fn rebase(bytes: Vec<u8>, base: u64) -> (Vec<u8>, Option<String>) {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return (bytes, Some(format!("--image-base {base:#x} ignored: not an ELF")));
    }
    let c = match bytes[4] {
        1 => &C32,
        2 => &C64,
        _ => return (bytes, None),
    };
    let le = bytes[5] == 1;
    let e_type = read_uint(&bytes, 16, 2, le);
    if e_type != ET_DYN {
        let kind = if e_type == 2 { "an ET_EXEC is loaded at its link address" } else { "only ET_DYN images move" };
        return (bytes, Some(format!("--image-base {base:#x} ignored: {kind}")));
    }
    let phoff = read_uint(&bytes, c.phoff, c.w, le) as usize;
    let phentsize = read_uint(&bytes, c.phentsize, 2, le) as usize;
    let phnum = read_uint(&bytes, c.phnum, 2, le) as usize;
    let phdrs: Vec<usize> = (0..phnum)
        .filter_map(|i| phoff.checked_add(i * phentsize))
        .filter(|&ph| ph.checked_add(c.p_memsz + c.w).is_some_and(|end| end <= bytes.len()))
        .collect();
    let loads: Vec<(u64, u64, u64)> = phdrs
        .iter()
        .filter(|&&ph| read_uint(&bytes, ph, 4, le) == PT_LOAD)
        .map(|&ph| {
            (
                read_uint(&bytes, ph + c.p_vaddr, c.w, le),
                read_uint(&bytes, ph + c.p_offset, c.w, le),
                read_uint(&bytes, ph + c.p_filesz, c.w, le),
            )
        })
        .collect();
    let Some(lowest) = loads.iter().map(|l| l.0).min() else {
        return (bytes, Some(format!("--image-base {base:#x} ignored: no PT_LOAD segment")));
    };
    if lowest == base {
        return (bytes, None);
    }
    let top = phdrs
        .iter()
        .filter(|&&ph| read_uint(&bytes, ph, 4, le) == PT_LOAD)
        .map(|&ph| read_uint(&bytes, ph + c.p_vaddr, c.w, le).saturating_add(read_uint(&bytes, ph + c.p_memsz, c.w, le)))
        .max()
        .unwrap_or(lowest);
    // Move by whole pages of the image's segment alignment: anything finer breaks
    // ADRP pages, RELR words and ARM Thumb bits. Alignment counts up to the largest
    // page size, 64 KiB; past that (x86-64's 2 MiB, a damaged p_align) it is a
    // mapping hint no code depends on, and angr ignores it.
    let align = phdrs
        .iter()
        .filter(|&&ph| read_uint(&bytes, ph, 4, le) == PT_LOAD)
        .map(|&ph| read_uint(&bytes, ph + c.p_align, c.w, le))
        .filter(|a| a.is_power_of_two())
        .fold(0x1000, u64::max)
        .min(0x1_0000);
    if base.wrapping_sub(lowest) % align != 0 {
        return (bytes, Some(format!(
            "--image-base {base:#x} ignored: it moves the image by {:#x}, not a multiple of its {align:#x} segment alignment",
            base.wrapping_sub(lowest)
        )));
    }
    let limit = if c.w == 4 { 1u128 << 32 } else { 1u128 << 64 };
    if u128::from(base) + u128::from(top - lowest) > limit {
        return (bytes, Some(format!("--image-base {base:#x} ignored: the image does not fit the {}-bit address space there", 8 * c.w)));
    }
    let mut r = Rebase {
        src: &bytes,
        out: bytes.clone(),
        c,
        le,
        machine: read_uint(&bytes, 18, 2, le),
        delta: base.wrapping_sub(lowest),
        loads,
        done: HashSet::new(),
        words: 0,
    };

    r.shift(c.entry, c.w);
    let mut dynamic = None;
    for &ph in &phdrs {
        let p_type = r.rd(ph, 4);
        if p_type == PT_DYNAMIC {
            dynamic = Some((r.rd(ph + c.p_offset, c.w), r.rd(ph + c.p_filesz, c.w)));
        }
        let empty = r.rd(ph + c.p_vaddr, c.w) == 0 && r.rd(ph + c.p_memsz, c.w) == 0;
        if p_type != 0 && p_type != PT_GNU_STACK && !empty {
            r.shift(ph + c.p_vaddr, c.w);
            r.shift(ph + c.p_paddr, c.w);
        }
    }

    // Section headers and the symbol tables they locate.
    let shoff = r.rd(c.shoff, c.w) as usize;
    let shentsize = r.rd(c.shentsize, 2) as usize;
    let mut shnum = r.rd(c.shnum, 2) as usize;
    if shnum == 0 && shoff != 0 {
        shnum = r.rd(shoff.saturating_add(c.sh_size), c.w) as usize; // extended numbering
    }
    let mut symtabs: Vec<(usize, u64)> = Vec::new();
    if shoff != 0 && shentsize != 0 && shoff.saturating_add(shnum.saturating_mul(shentsize)) <= bytes.len() {
        for i in 0..shnum {
            let sh = shoff + i * shentsize;
            let sh_type = r.rd(sh + 4, 4);
            if r.rd(sh + c.sh_flags, c.w) & SHF_ALLOC != 0 {
                r.shift(sh + c.sh_addr, c.w);
            }
            let (off, size) = (r.rd(sh + c.sh_offset, c.w), r.rd(sh + c.sh_size, c.w));
            if matches!(sh_type, SHT_SYMTAB | SHT_DYNSYM) {
                symtabs.push((off as usize, size / c.sym_size));
            }
            if sh_type == SHT_DYNAMIC && dynamic.is_none() {
                dynamic = Some((off, size));
            }
        }
    }

    // `.dynamic`: read every tag first, then shift the pointer ones.
    let mut tags: Vec<(u64, u64)> = Vec::new();
    if let Some((off, size)) = dynamic {
        let ent = 2 * c.w;
        for i in 0..(size as usize / ent) {
            let Some(at) = (off as usize).checked_add(i * ent).filter(|at| at.checked_add(ent).is_some_and(|end| end <= bytes.len())) else { break };
            let tag = r.rd(at, c.w);
            if tag == DT_NULL {
                break;
            }
            tags.push((tag, r.rd(at + c.w, c.w)));
            if PTR_TAGS.contains(&tag) || machine_ptr_tag(r.machine, tag) {
                r.shift(at + c.w, c.w);
            }
        }
    }
    let tag = |t: u64| tags.iter().find(|&&(k, _)| k == t).map(|&(_, v)| v);

    // `.dynsym` located by `.dynamic`, for an image with no section headers.
    if let Some(symtab) = tag(DT_SYMTAB) {
        if let Some(n) = dynsym_count(&r, tag(DT_HASH), tag(DT_GNU_HASH)).or(tag(DT_MIPS_SYMTABNO)) {
            if let Some(off) = r.offset_of(symtab, 0) {
                symtabs.push((off, n));
            }
        }
    }
    let syment = c.sym_size as usize;
    for (off, n) in symtabs {
        let fits = bytes.len().saturating_sub(off) / syment;
        for i in 0..(n as usize).min(fits) {
            let sym = off + i * syment;
            let shndx = r.rd(sym + c.st_shndx, 2);
            let value = r.rd(sym + c.st_value, c.w);
            let tls = r.rd(sym + c.st_info, 1) & 0xf == STT_TLS;
            if !tls && shndx != SHN_ABS && shndx != SHN_COMMON && (shndx != SHN_UNDEF || value != 0) {
                r.shift(sym + c.st_value, c.w);
            }
        }
    }

    // Dynamic relocations.
    let gotsym = tag(DT_MIPS_GOTSYM);
    let rela_plt = tag(DT_PLTREL) == Some(DT_RELA);
    for (table, size, rela, ent) in [
        (tag(DT_RELA), tag(DT_RELASZ), true, tag(DT_RELAENT)),
        (tag(DT_REL), tag(DT_RELSZ), false, tag(DT_RELENT)),
        (tag(DT_JMPREL), tag(DT_PLTRELSZ), rela_plt, None),
    ] {
        if let (Some(table), Some(size)) = (table, size) {
            let ent = ent.unwrap_or((if rela { 3 } else { 2 }) * c.w as u64);
            relocate(&mut r, table, size, ent, rela, gotsym);
        }
    }
    for (table, size) in [(DT_RELR, DT_RELRSZ), (DT_ANDROID_RELR, DT_ANDROID_RELRSZ)] {
        if let (Some(table), Some(size)) = (tag(table), tag(size)) {
            relr(&mut r, table, size);
        }
    }
    if r.machine == EM_MIPS {
        mips_got(&mut r, tag(DT_PLTGOT), tag(DT_MIPS_LOCAL_GOTNO), gotsym, tag(DT_MIPS_SYMTABNO));
    }

    let (words, delta) = (r.words, r.delta & r.mask());
    let mut out = r.out;
    // The full wrapping delta: a downward move is a "negative" one that only
    // lands back in range after the wrap, which the masked one does not.
    let dwarf = match dwarf::rebase(&bytes, &mut out, c, le, (lowest, top), r.delta) {
        Ok(0) => String::new(),
        Ok(n) => format!("; DWARF rewritten ({n} sections)"),
        Err(e) => format!("; DWARF dropped, its addresses could not be rewritten: {e}"),
    };
    let note = format!(
        "ELF rebased from {lowest:#x} to {base:#x} (--image-base): {words} address fields shifted by {delta:#x}{dwarf}"
    );
    (out, Some(note))
}

/// The `.debug_*` sections, re-encoded at the new base with gimli's writer.
mod dwarf {
    use super::{read_uint, write_uint, Class};
    use gimli::write::{Address, EndianVec, FrameTable, Sections, Writer};
    use gimli::{EndianSlice, RunTimeEndian};
    use object::read::{Object, ObjectSection};

    const SHT_NOBITS: u64 = 8;
    const SHF_COMPRESSED: u64 = 0x800;

    /// Rewrite `out`'s DWARF so every address inside `image` moves by `delta`;
    /// one outside it (-1 for a discarded function) stays. Returns how many
    /// sections were written. On error every `.debug_*` section is emptied, so
    /// no unshifted address survives.
    pub(super) fn rebase(
        src: &[u8],
        out: &mut Vec<u8>,
        c: &Class,
        le: bool,
        image: (u64, u64),
        delta: u64,
    ) -> Result<usize, String> {
        let Ok(file) = object::File::parse(src) else { return Ok(0) };
        // Debug info is never loaded; an SHF_ALLOC `.debug_gdb_scripts` is image data.
        let unloaded = |s: &object::Section| !matches!(s.flags(), object::SectionFlags::Elf { sh_flags } if sh_flags & super::SHF_ALLOC != 0);
        let debug: Vec<(usize, String)> = file
            .sections()
            .filter(unloaded)
            .filter_map(|s| Some((s.index().0, s.name().ok()?.to_string())))
            .filter(|(_, name)| name.starts_with(".debug_") || name == ".gdb_index")
            .collect();
        if debug.is_empty() {
            return Ok(0);
        }
        // gimli's writer asserts on input it cannot encode; that is a reason to
        // drop the DWARF, not to abort the load. Only where panics unwind: wasm32
        // builds abort, so enabling --image-base in kuna-wasm needs this checked
        // up front instead.
        let written = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| convert(&file, le, image, delta)))
            .unwrap_or_else(|_| Err("gimli could not encode it".into()));
        let shdr = |i: usize| {
            let shoff = read_uint(src, c.shoff, c.w, le) as usize;
            shoff + i * read_uint(src, c.shentsize, 2, le) as usize
        };
        let mut placed = 0;
        let result = written.and_then(|sections| {
            for (name, data) in &sections {
                let Some(&(i, _)) = debug.iter().find(|(_, n)| n == name) else {
                    if data.is_empty() {
                        continue;
                    }
                    return Err(format!("no {name} section to hold it"));
                };
                place(out, shdr(i), c, le, data);
                placed += 1;
            }
            // An index the writer does not regenerate points at the old .debug_info.
            for (i, name) in &debug {
                if !sections.iter().any(|(n, _)| n == name) {
                    empty(out, shdr(*i), c, le);
                }
            }
            Ok(placed)
        });
        if result.is_err() {
            for &(i, _) in &debug {
                empty(out, shdr(i), c, le);
            }
        }
        result
    }

    /// gimli's writer, shifting every address it writes. The conversion itself
    /// is the identity: a DWARF 2-4 range or location list entry is read as an
    /// address even when it is an offset from the unit's base, and gimli tells
    /// the two apart by assuming the conversion keeps values. Offsets are written
    /// with `write_udata`, so only true addresses pass through here.
    /// Marks an address [`Shift`] writes unchanged.
    const KEEP: usize = usize::MAX;

    #[derive(Clone)]
    struct Shift {
        inner: EndianVec<RunTimeEndian>,
        image: (u64, u64),
        delta: u64,
    }

    impl Writer for Shift {
        type Endian = RunTimeEndian;
        fn endian(&self) -> RunTimeEndian {
            self.inner.endian()
        }
        fn len(&self) -> usize {
            self.inner.len()
        }
        fn write(&mut self, bytes: &[u8]) -> gimli::write::Result<()> {
            self.inner.write(bytes)
        }
        fn write_at(&mut self, offset: usize, bytes: &[u8]) -> gimli::write::Result<()> {
            self.inner.write_at(offset, bytes)
        }
        fn write_address(&mut self, address: Address, size: u8) -> gimli::write::Result<()> {
            let (lo, hi) = self.image;
            let address = match address {
                // `hi` is the exclusive end of the last range in the image.
                Address::Constant(a) if (lo..=hi).contains(&a) => Address::Constant(a.wrapping_add(self.delta)),
                Address::Symbol { symbol: KEEP, addend } => Address::Constant(addend as u64),
                other => other,
            };
            self.inner.write_address(address, size)
        }
    }

    /// Read the original DWARF and write it back with shifted addresses.
    fn convert(file: &object::File, le: bool, image: (u64, u64), delta: u64) -> Result<Vec<(String, Vec<u8>)>, String> {
        let endian = if le { RunTimeEndian::Little } else { RunTimeEndian::Big };
        let mut data = std::collections::HashMap::<String, std::borrow::Cow<[u8]>>::new();
        for s in file.sections() {
            let Ok(name) = s.name() else { continue };
            if name.starts_with(".debug_") {
                // Compressed DWARF (-gz) needs a decompressor kuna's `object` lacks;
                // kuna does not read it without --image-base either.
                let bytes = s.uncompressed_data().map_err(|e| format!("{name}: {e}"))?;
                data.insert(name.to_string(), bytes);
            }
        }
        let load = |id: gimli::SectionId| -> Result<EndianSlice<RunTimeEndian>, gimli::Error> {
            Ok(EndianSlice::new(data.get(id.name()).map_or(&[][..], |d| &d[..]), endian))
        };
        let same = |a: u64| Some(Address::Constant(a));
        let s = |e: &dyn std::fmt::Display| e.to_string();
        let read = gimli::read::Dwarf::load(load).map_err(|e| s(&e))?;
        let mut dwarf = gimli::write::Dwarf::default();
        {
            let mut units = read.units();
            let mut convert = dwarf.convert(&read).map_err(|e| s(&e))?;
            while let Some((mut unit, root)) = convert.read_unit().map_err(|e| s(&e))? {
                let header = units.next().map_err(|e| s(&e))?.ok_or("unit count mismatch")?;
                let read_unit = read.unit(header).map_err(|e| s(&e))?;
                if let Some(program) = &read_unit.line_program {
                    // gimli's LineProgram::new asserts line_base <= 0 and line_base +
                    // line_range as i8 > 0; the i8 sum overflows (debug) or wraps
                    // (release) past 127, so any such range is refused too.
                    let e = program.header().line_encoding();
                    if e.line_base > 0 || e.line_range > 127 || i16::from(e.line_base) + i16::from(e.line_range) <= 0 {
                        return Err(format!("a line program with line_base {} and line_range {}", e.line_base, e.line_range));
                    }
                }
                unit.convert(root, &same).map_err(|e| s(&e))?;
                // A DWARF 2-4 unit whose base is 0 has absolute range and location
                // list entries, which gimli writes as addresses that move. Its base
                // must stay 0, or a reader adds the delta twice. (DWARF 5 offset
                // pairs stay offsets, so there the base moves like any address.)
                let (root, version) = (unit.unit.root(), unit.unit.encoding().version);
                let base = unit.unit.get_mut(root);
                if version <= 4 {
                    if let Some(gimli::write::AttributeValue::Address(Address::Constant(0))) = base.get(gimli::DW_AT_low_pc) {
                        base.set(gimli::DW_AT_low_pc, gimli::write::AttributeValue::Address(Address::Symbol { symbol: KEEP, addend: 0 }));
                    }
                }
                // gimli 0.33 replays each DW_LNE_set_address as 0 to make rows offsets,
                // and its reader takes a set_address below the current address for a
                // tombstone: every row after a mid-sequence set_address (GCC -O2)
                // keeps the wrong offset. Rebuild the rows from the reader proper; a
                // fresh conversion supplies the same file table the DIEs refer to.
                let exact = read_unit.line_program.as_ref().map(|p| byte_steps(p.header().line_encoding()));
                if let (Some(program), Some(mut files_only)) =
                    (read_unit.line_program.clone(), unit.read_line_program(None, exact).map_err(|e| s(&e))?)
                {
                    while files_only.read_row().map_err(|e| s(&e))?.is_some() {}
                    let (mut out, files) = files_only.program();
                    line_rows(&mut out, &files, program)?;
                    unit.set_line_program(out, files);
                }
            }
        }
        let mut sections = Sections::new(Shift { inner: EndianVec::new(endian), image, delta });
        dwarf.write(&mut sections).map_err(|e| e.to_string())?;
        if let Some(frame) = data.get(".debug_frame").filter(|d| !d.is_empty()) {
            let mut debug_frame = gimli::read::DebugFrame::new(frame, endian);
            debug_frame.set_address_size(if file.is_64() { 8 } else { 4 });
            FrameTable::from(&debug_frame, &same)
                .and_then(|t| t.write_debug_frame(&mut sections.debug_frame).map_err(Into::into))
                .map_err(|e| format!(".debug_frame: {e}"))?;
        }
        let mut all = Vec::new();
        sections
            .for_each(|id, w| -> Result<(), ()> {
                all.push((id.name().to_string(), w.inner.slice().to_vec()));
                Ok(())
            })
            .ok();
        Ok(all)
    }

    /// `encoding` with a minimum instruction length of 1, so every row offset is
    /// encodable: `DW_LNS_fixed_advance_pc` can reach an address the source's
    /// minimum length does not divide, and gimli's writer would truncate it.
    pub(super) fn byte_steps(encoding: gimli::LineEncoding) -> gimli::LineEncoding {
        gimli::LineEncoding { minimum_instruction_length: 1, ..encoding }
    }

    /// Fill `out` with `program`'s rows: each sequence begins at its first row's
    /// absolute address and every row is an offset from it.
    pub(super) fn line_rows<R: gimli::Reader<Offset = usize>>(
        out: &mut gimli::write::LineProgram,
        files: &[gimli::write::FileId],
        program: gimli::read::IncompleteLineProgram<R>,
    ) -> Result<(), String> {
        let mut rows = program.rows();
        let mut start = None;
        while let Some((_, row)) = rows.next_row().map_err(|e| e.to_string())? {
            let base = *start.get_or_insert_with(|| {
                out.begin_sequence(Some(Address::Constant(row.address())));
                row.address()
            });
            let offset = row.address().checked_sub(base).ok_or("a line row address decreased")?;
            if row.end_sequence() {
                out.row().op_index = row.op_index(); // a VLIW sequence can end mid-bundle
                out.end_sequence(offset);
                start = None;
                continue;
            }
            *out.row() = gimli::write::LineRow {
                address_offset: offset,
                op_index: row.op_index(),
                file: *files.get(row.file_index() as usize).ok_or("a line row names no file")?,
                line: row.line().map_or(0, |l| l.get()),
                column: match row.column() {
                    gimli::read::ColumnType::LeftEdge => 0,
                    gimli::read::ColumnType::Column(c) => c.get(),
                },
                discriminator: row.discriminator(),
                is_statement: row.is_stmt(),
                basic_block: row.basic_block(),
                prologue_end: row.prologue_end(),
                epilogue_begin: row.epilogue_begin(),
                isa: row.isa(),
            };
            out.generate_row();
        }
        if start.is_some() {
            return Err("a line sequence has no end".into());
        }
        Ok(())
    }

    /// Put `data` in section header `sh`: in place when it fits, else appended.
    fn place(out: &mut Vec<u8>, sh: usize, c: &Class, le: bool, data: &[u8]) {
        let (off, size) = (read_uint(out, sh + c.sh_offset, c.w, le) as usize, read_uint(out, sh + c.sh_size, c.w, le) as usize);
        let at = if data.len() <= size && off.saturating_add(size) <= out.len() {
            off
        } else {
            out.resize(out.len().next_multiple_of(8), 0);
            out.extend_from_slice(data);
            out.len() - data.len()
        };
        out[at..at + data.len()].copy_from_slice(data);
        write_uint(out, sh + c.sh_offset, c.w, le, at as u64);
        write_uint(out, sh + c.sh_size, c.w, le, data.len() as u64);
        let flags = read_uint(out, sh + c.sh_flags, c.w, le);
        write_uint(out, sh + c.sh_flags, c.w, le, flags & !SHF_COMPRESSED);
    }

    /// Empty section header `sh`: it reads back as no data.
    fn empty(out: &mut [u8], sh: usize, c: &Class, le: bool) {
        write_uint(out, sh + 4, 4, le, SHT_NOBITS);
        write_uint(out, sh + c.sh_size, c.w, le, 0);
        let flags = read_uint(out, sh + c.sh_flags, c.w, le);
        write_uint(out, sh + c.sh_flags, c.w, le, flags & !SHF_COMPRESSED);
    }
}

/// Print a [`rebase`] note once per file, however the caller spelled its path:
/// the engine and the CLI's own readers both report it.
pub fn report(path: &str, note: &str) {
    let key = std::fs::canonicalize(path).map_or_else(|_| path.to_string(), |p| p.display().to_string());
    kuna_base::notes::say_once(&key, &format!("[kuna] {note}"));
}

/// The `.dynsym` entry count, from `DT_HASH`'s `nchain` or by walking `DT_GNU_HASH`.
fn dynsym_count(r: &Rebase, hash: Option<u64>, gnu_hash: Option<u64>) -> Option<u64> {
    if let Some(off) = hash.and_then(|h| r.offset_of(h, 8)) {
        return Some(r.rd(off + 4, 4));
    }
    let off = r.offset_of(gnu_hash?, 16)?;
    let (nbuckets, symoffset, bloom) = (r.rd(off, 4), r.rd(off + 4, 4), r.rd(off + 8, 4));
    let buckets = (bloom as usize).checked_mul(r.c.w)?.checked_add(off + 16)?;
    if buckets.checked_add(4 * nbuckets as usize)? > r.src.len() {
        return None;
    }
    let last = (0..nbuckets as usize).map(|i| r.rd(buckets + 4 * i, 4)).max().unwrap_or(0);
    if last < symoffset {
        return Some(symoffset);
    }
    let chains = buckets + 4 * nbuckets as usize;
    let mut i = last;
    while i - symoffset < 1 << 24 {
        let at = chains + 4 * (i - symoffset) as usize;
        if at + 4 > r.src.len() || r.rd(at, 4) & 1 == 1 {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// Shift each relocation's place, and the value of a relative one.
fn relocate(r: &mut Rebase, table: u64, size: u64, ent: u64, rela: bool, gotsym: Option<u64>) {
    let w = r.c.w;
    let Some(base) = r.offset_of(table, size) else { return };
    if ent < (if rela { 3 } else { 2 }) * w as u64 {
        return;
    }
    let (relative, jump_slot) = reloc_types(r.machine);
    let mips64el = r.machine == EM_MIPS && w == 8 && r.le;
    for i in 0..(size / ent) as usize {
        let at = base + i * ent as usize;
        let place = r.rd(at, w);
        let info = r.rd(at + w, w);
        let (sym, ty) = match (w, mips64el) {
            (4, _) => (info >> 8, (info & 0xff) as u32),
            (_, true) => (info & 0xffff_ffff, (info >> 56) as u32),
            _ if r.machine == EM_MIPS => (info >> 32, (info & 0xff) as u32),
            _ => (info >> 32, (info & 0xffff_ffff) as u32),
        };
        r.shift(at, w);
        // MIPS REL32 against a local (below DT_MIPS_GOTSYM) holds the link-time address.
        let mips_rel32 = r.machine == EM_MIPS && ty == object::elf::R_MIPS_REL32 && sym < gotsym.unwrap_or(1);
        let is_relative = relative.contains(&ty) || mips_rel32;
        let addend = r.rd(at + 2 * w, w);
        if is_relative && rela {
            r.shift(at + 2 * w, w); // before the place lookup: a .bss place has no file bytes
        }
        let Some(slot) = r.offset_of(place, w as u64) else { continue };
        let stored = r.rd(slot, w);
        if is_relative {
            if !rela || (stored != 0 && stored == addend) {
                r.shift(slot, w);
            }
        } else if Some(ty) == jump_slot && stored != 0 {
            r.shift(slot, w);
        }
    }
}

/// `DT_RELR`: each address entry moves, and so does every slot it covers.
fn relr(r: &mut Rebase, table: u64, size: u64) {
    let Some(base) = r.offset_of(table, size) else { return };
    let w = r.c.w;
    let mut next = 0u64;
    for i in 0..(size as usize / w) {
        let at = base + i * w;
        let entry = r.rd(at, w);
        if entry & 1 == 0 {
            r.shift(at, w);
            if let Some(slot) = r.offset_of(entry, w as u64) {
                r.shift(slot, w);
            }
            next = entry.wrapping_add(w as u64);
        } else {
            for bit in 1..(8 * w as u64) {
                if (entry >> bit) & 1 == 1 {
                    if let Some(slot) = r.offset_of(next.wrapping_add((bit - 1) * w as u64), w as u64) {
                        r.shift(slot, w);
                    }
                }
            }
            next = next.wrapping_add((8 * w as u64 - 1) * w as u64);
        }
    }
}

/// The MIPS primary GOT: ld.so adds the load bias to every local entry and
/// binds each global one to its symbol's (or lazy stub's) address, with no
/// relocation records. Entry 0 is the resolver and entry 1, top bit set, the
/// module pointer; both are written at run time.
fn mips_got(r: &mut Rebase, got: Option<u64>, local: Option<u64>, gotsym: Option<u64>, symtabno: Option<u64>) {
    let (Some(got), Some(local)) = (got, local) else { return };
    let globals = symtabno.zip(gotsym).map_or(0, |(n, g)| n.saturating_sub(g));
    let w = r.c.w;
    let msb = 1u64 << (8 * w - 1);
    for i in 1..local.saturating_add(globals) {
        let Some(slot) = i.checked_mul(w as u64).and_then(|o| got.checked_add(o)).and_then(|a| r.offset_of(a, w as u64)) else { break };
        let v = r.rd(slot, w);
        // A local entry moves even when 0 (glibc adds l_addr to each); a 0 global is an import.
        let moves = if i < local { !(i == 1 && v & msb != 0) } else { v != 0 };
        if moves {
            r.shift(slot, w);
        }
    }
}

#[cfg(test)]
mod tests;
