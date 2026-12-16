//! (kuna) ELF import markup read out of `PT_DYNAMIC` — the segment-only twin of
//! the section-driven inputs [`crate::loader::elf_plt`] normally uses.
//!
//! ## The gap
//!
//! Every route by which kuna learns an import's name is keyed on the section
//! table: `object`'s `dynamic_relocations()` builds its iterator by scanning the
//! `SectionTable` for `SHT_REL`/`SHT_RELA`, `dynamic_symbols()` reads `.dynsym`
//! as a section, and [`elf_plt`](crate::loader::elf_plt) locates the stubs
//! themselves by `.plt`/`.plt.sec`/`.plt.got` section name. An ELF with no
//! usable section table therefore gets its bytes and none of its import markup,
//! and a call to `puts@plt` renders `(*dat_7f98)()`.
//!
//! Nothing about that information is section-bound: `PT_DYNAMIC` names the
//! symbol table, the string table and both relocation tables by virtual address,
//! which is exactly how the run-time loader finds them. This module reads them
//! that way.
//!
//! ## What it produces
//!
//! [`dynamic_imports`] returns `got_slot_vma → import_name` built from every
//! symbol-bearing entry of `DT_JMPREL` and `DT_RELA`/`DT_REL` — the same map
//! `elf_plt::build_got_name_map` builds from `dynamic_relocations()`, from the
//! same bytes by a different route — plus `DT_PLTGOT`, which is the i386
//! `_GLOBAL_OFFSET_TABLE_` anchor its PIE stub decoder needs.
//!
//! [`exec_segments`] returns the executable `PT_LOAD` windows the stubs live in.
//! The PLT is *not* reconstructed as a range: there is no section name left to
//! find it by, and guessing a sub-range of an executable segment is how a stub
//! gets named off by one entry. The fallback checks are
//! architecture-specific. The x86-64 fallback additionally checks the linker
//! entry layout and excludes known function bodies before naming a stub.
//!
//! Total and non-panicking: a truncated, hostile or simply sectionless-and-static
//! file yields `None`/empty and leaves the caller's behavior unchanged.

use std::collections::HashMap;

use object::Object;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1;

const DT_NULL: u64 = 0;
const DT_PLTRELSZ: u64 = 2;
const DT_PLTGOT: u64 = 3;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_SYMENT: u64 = 11;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_PLTREL: u64 = 20;
const DT_JMPREL: u64 = 23;

/// The import facts recoverable from the dynamic segment alone.
pub(crate) struct DynImports {
    /// GOT slot VMA → imported symbol name (`@VERSION` stripped), from every
    /// symbol-bearing dynamic relocation.
    pub got_to_name: HashMap<u64, Vec<u8>>,
    /// JUMP_SLOT and anonymous IRELATIVE slots that identify x86-64 PLT linkage.
    /// A nonzero JUMP_SLOT addend marks the indirect jump instruction.
    pub plt_slots: HashMap<u64, u64>,
    /// `DT_PLTGOT` — the GOT base, i.e. `_GLOBAL_OFFSET_TABLE_`. `None` when the
    /// image declares no PLT GOT.
    pub pltgot: Option<u64>,
    /// The TLS descriptor resolver entry and the GOT slot it jumps through.
    pub tlsdesc: Option<(u64, u64)>,
}

/// A parsed ELF header + program-header table, enough to translate a VMA to a
/// file offset. Built by [`Image::parse`]; every accessor is bounds-checked.
struct Image<'a> {
    bytes: &'a [u8],
    is64: bool,
    le: bool,
    /// `(p_type, p_flags, p_offset, p_vaddr, p_filesz)` per program header.
    phdrs: Vec<(u32, u32, u64, u64, u64)>,
}

impl<'a> Image<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
            return None;
        }
        let is64 = match bytes[4] {
            1 => false,
            2 => true,
            _ => return None,
        };
        let le = match bytes[5] {
            1 => true,
            2 => false,
            _ => return None,
        };
        let mut img = Image { bytes, is64, le, phdrs: Vec::new() };
        let (phoff, phentsize, phnum) = if is64 {
            (img.u64at(0x20)?, img.u16at(0x36)? as usize, img.u16at(0x38)? as usize)
        } else {
            (img.u32at(0x1c)? as u64, img.u16at(0x2a)? as usize, img.u16at(0x2c)? as usize)
        };
        if phentsize < if is64 { 56 } else { 32 } {
            return None;
        }
        for i in 0..phnum {
            let ph = (phoff as usize).checked_add(i.checked_mul(phentsize)?)?;
            let p_type = img.u32at(ph)?;
            let (flags, off, vaddr, filesz) = if is64 {
                (img.u32at(ph + 4)?, img.u64at(ph + 8)?, img.u64at(ph + 0x10)?, img.u64at(ph + 0x20)?)
            } else {
                (
                    img.u32at(ph + 24)?,
                    img.u32at(ph + 4)? as u64,
                    img.u32at(ph + 8)? as u64,
                    img.u32at(ph + 16)? as u64,
                )
            };
            img.phdrs.push((p_type, flags, off, vaddr, filesz));
        }
        Some(img)
    }

    fn u16at(&self, o: usize) -> Option<u16> {
        let b: [u8; 2] = self.bytes.get(o..o + 2)?.try_into().ok()?;
        Some(if self.le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) })
    }

    fn u32at(&self, o: usize) -> Option<u32> {
        let b: [u8; 4] = self.bytes.get(o..o + 4)?.try_into().ok()?;
        Some(if self.le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) })
    }

    fn u64at(&self, o: usize) -> Option<u64> {
        let b: [u8; 8] = self.bytes.get(o..o + 8)?.try_into().ok()?;
        Some(if self.le { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) })
    }

    /// Pointer-width word (`Elf32_Addr`/`Elf64_Addr`) at a file offset.
    fn wordat(&self, o: usize) -> Option<u64> {
        if self.is64 {
            self.u64at(o)
        } else {
            self.u32at(o).map(u64::from)
        }
    }

    /// File offset of a virtual address, per the `PT_LOAD` map. `None` when no
    /// loadable segment has that address backed by file bytes.
    fn off_of(&self, vma: u64) -> Option<usize> {
        for &(p_type, _, off, vaddr, filesz) in &self.phdrs {
            if p_type != PT_LOAD || filesz == 0 {
                continue;
            }
            if vma >= vaddr && vma - vaddr < filesz {
                return usize::try_from(off.checked_add(vma - vaddr)?).ok();
            }
        }
        None
    }

    /// The NUL-terminated string at `vma`, capped at 4 KiB.
    fn cstr_at(&self, vma: u64) -> Option<&'a [u8]> {
        let off = self.off_of(vma)?;
        let tail = self.bytes.get(off..)?;
        bounded_name(tail)
    }
}

fn bounded_name(tail: &[u8]) -> Option<&[u8]> {
    let end = memchr::memchr(0, &tail[..tail.len().min(4096)])?;
    Some(&tail[..end])
}

/// Executable `PT_LOAD` windows as `(vma, file bytes)`, in program-header order.
///
/// Empty for a non-ELF or header-truncated input. `p_memsz` beyond `p_filesz` is
/// zero-fill, so only the file-backed part is returned — a stub decoder has
/// nothing to read past it.
pub(crate) fn exec_segments(bytes: &[u8]) -> Vec<(u64, &[u8])> {
    let Some(img) = Image::parse(bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &(p_type, flags, off, vaddr, filesz) in &img.phdrs {
        if p_type != PT_LOAD || flags & PF_X == 0 || filesz == 0 {
            continue;
        }
        let (Ok(off), Ok(filesz)) = (usize::try_from(off), usize::try_from(filesz)) else {
            continue;
        };
        if let Some(data) = bytes.get(off..off.saturating_add(filesz)) {
            out.push((vaddr, data));
        }
    }
    out
}

/// Read the dynamic segment's import markup: `got_slot → name` plus `DT_PLTGOT`.
///
/// `None` when the file is not an ELF, has no `PT_DYNAMIC`, or names no symbol
/// and string table (a statically linked image). An empty `got_to_name` on a
/// present dynamic segment is a legitimate answer — the image imports nothing.
pub(crate) fn dynamic_imports(bytes: &[u8]) -> Option<DynImports> {
    let img = Image::parse(bytes)?;
    let tags = dynamic_tags(&img)?;

    let get = |t: u64| tags.iter().rev().find(|&&(tag, _)| tag == t).map(|&(_, v)| v);
    let pltgot = get(DT_PLTGOT);
    let tlsdesc = get(object::elf::DT_TLSDESC_PLT as u64).zip(get(object::elf::DT_TLSDESC_GOT as u64));
    let mut plt_slots = HashMap::new();
    let (Some(symtab), Some(strtab)) = (get(DT_SYMTAB), get(DT_STRTAB)) else {
        return Some(DynImports { got_to_name: HashMap::new(), plt_slots, pltgot, tlsdesc });
    };
    // `DT_SYMENT` is mandatory alongside `DT_SYMTAB`, and an image that omits it or
    // declares a stride shorter than the symbol it strides over is not readable at
    // all; the ABI size is the only defensible reading.
    let abi_syment = if img.is64 { 24 } else { 16 };
    let syment = get(DT_SYMENT).filter(|&s| s >= abi_syment).unwrap_or(abi_syment);

    let mut got_to_name: HashMap<u64, Vec<u8>> = HashMap::new();
    let x86 = img.u16at(18) == Some(object::elf::EM_X86_64);
    visit_relocations(&img, &get, |_, r_offset, r_info, addend| {
        let sym = if img.is64 { r_info >> 32 } else { r_info >> 8 };
        let kind = if img.is64 { r_info as u32 } else { u32::from(r_info as u8) };
        if x86 {
            match (kind, sym) {
                (object::elf::R_X86_64_IRELATIVE, 0) => { plt_slots.insert(r_offset, 0); }
                (object::elf::R_X86_64_JUMP_SLOT, 1..) => { plt_slots.insert(r_offset, addend); }
                _ => {}
            }
        }
        if sym == 0 {
            return;
        }
        let Some(st_off) =
            sym.checked_mul(syment).and_then(|d| symtab.checked_add(d)).and_then(|v| img.off_of(v))
        else {
            return;
        };
        let Some(st_name) = img.u32at(st_off) else {
            return;
        };
        if st_name == 0 {
            return;
        }
        let Some(name) = strtab.checked_add(u64::from(st_name)).and_then(|v| img.cstr_at(v)) else {
            return;
        };
        if name.is_empty() {
            return;
        }
        got_to_name.entry(r_offset).or_insert_with(|| super::elf_plt::strip_version(name));

    });
    Some(DynImports { got_to_name, plt_slots, pltgot, tlsdesc })
}

/// The raw bytes of a parsed ELF, for the `PT_DYNAMIC` readers. `None` off ELF.
pub fn elf_bytes<'a>(file: &object::File<'a>) -> Option<&'a [u8]> {
    match file {
        object::File::Elf32(elf) => Some(elf.data()),
        object::File::Elf64(elf) => Some(elf.data()),
        _ => None,
    }
}

/// The ARM/MIPS entries an image without section headers names in its
/// `PT_DYNAMIC` symbols, each with the end of the range it states a mode for
/// (its `st_size`, `None` when unknown) and whether it is Thumb/MIPS16/microMIPS
/// code (an odd value, as for section symbols, beats an even one at the same
/// entry). A sized range ends the mode with the function, so code no symbol
/// covers (a PLT entry) keeps the default instead of the last export's mode.
/// Empty when the image has a section table, whose symbols say this instead, or
/// no alternate-ISA entry at all.
pub(crate) fn isa_entries(file: &object::File) -> Vec<(u64, Option<u64>, bool)> {
    let mut modes: std::collections::BTreeMap<u64, (Option<u64>, bool)> = std::collections::BTreeMap::new();
    if let Some(bytes) = elf_bytes(file).filter(|_| file.sections().next().is_none()) {
        for (addr, alternate, size) in bindings(file, bytes).isa {
            let end = addr.checked_add(size).filter(|_| size > 0);
            let mode = modes.entry(addr).or_insert((end, alternate));
            if alternate && !mode.1 {
                *mode = (end, true);
            }
        }
        // The entry point states its mode the same way, symbol or not.
        let entry = file.entry();
        let arm = file.architecture() == object::Architecture::Arm;
        if entry != 0 && (arm || super::kuna_mipsabi::is_mips(file.architecture())) {
            modes.entry(entry & !1).or_insert((None, entry & 1 != 0));
        }
        // The PLT entries the segment scan decoded state their mode (bit 0), so an
        // unsized Thumb paint before an A32 PLT (an odd entry point) stops there.
        if arm {
            for stub in super::elf_plt::resolve_plt_imports(file, bytes) {
                modes.entry(stub.addr & !1).or_insert((None, stub.addr & 1 != 0));
            }
            // A lazy `DT_JMPREL` slot starts out holding the PLT resolver (PLT0),
            // which comes before every entry, whatever their layout (`--long-plt`).
            for resolver in plt_resolvers(bytes) {
                modes.entry(resolver & !1).or_insert((None, resolver & 1 != 0));
            }
        }
    }
    // A base-ISA entry only needs saying after an alternate-ISA one; an image
    // with none keeps the default and paints nothing.
    if !modes.values().any(|&(_, alternate)| alternate) {
        return Vec::new();
    }
    modes.into_iter().map(|(addr, (end, alternate))| (addr, end, alternate)).collect()
}

/// The executable addresses the `DT_JMPREL` slots hold in the file: on a lazily
/// bound image, the PLT resolver each slot starts out pointing at.
fn plt_resolvers(bytes: &[u8]) -> std::collections::BTreeSet<u64> {
    let mut out = std::collections::BTreeSet::new();
    let Some(img) = Image::parse(bytes) else { return out };
    let Some(tags) = dynamic_tags(&img) else { return out };
    let get = |t: u64| tags.iter().rev().find(|&&(tag, _)| tag == t).map(|&(_, v)| v);
    let rela = match get(DT_PLTREL) {
        Some(DT_RELA) => true,
        Some(DT_REL) => false,
        _ => return out,
    };
    let (Some(base), Some(size)) = (get(DT_JMPREL), get(DT_PLTRELSZ)) else { return out };
    let code = exec_segments(bytes);
    visit_reloc_table(&img, base, size, rela, &mut |_, slot, _, _| {
        let Some(value) = img.off_of(slot).and_then(|off| img.wordat(off)) else { return };
        if value != 0 && code.iter().any(|&(at, data)| value.checked_sub(at).is_some_and(|d| d < data.len() as u64)) {
            out.insert(value);
        }
    });
    out
}

/// The import linkage a stub can be recognized by, read from `PT_DYNAMIC` alone.
#[derive(Default)]
pub struct ImportSlots {
    /// Every symbol-bearing `DT_JMPREL`/`DT_RELA`/`DT_REL` slot plus, on MIPS, the
    /// global GOT entries of undefined symbols.
    pub slots: std::collections::HashSet<u64>,
    /// The symbol each slot is bound to (`@VERSION` stripped), where it has a name.
    pub names: HashMap<u64, Vec<u8>>,
    /// `DT_PLTGOT`: the GOT base a register-relative stub (i386 `%ebx`, MIPS
    /// `$gp`) reads through.
    pub pltgot: Option<u64>,
    /// `DT_PPC_GOT`: `_GLOBAL_OFFSET_TABLE_`, which a PowerPC `-fpic` stub reads
    /// through `r30`.
    pub ppc_got: Option<u64>,
    /// MIPS `(DT_PLTGOT, DT_MIPS_LOCAL_GOTNO, DT_MIPS_GOTSYM, word size)`: a lazy
    /// stub calls the resolver in `GOT[0]` with a symbol index, whose global GOT
    /// entry is `GOT[LOCAL_GOTNO + index - GOTSYM]`.
    pub mips_got: Option<(u64, u64, u64, u64)>,
}

/// Read [`ImportSlots`]. Empty for a non-ELF or static image.
///
/// A slot is an import slot when a `DT_JMPREL` entry names a symbol (a PLT
/// slot, including one interposing the image's own export) or when another
/// relocation, or a MIPS global GOT entry, binds it to an undefined function
/// (`STT_FUNC`/`STT_NOTYPE`). A `GLOB_DAT` to a function the image defines is a
/// local function pointer, not an import.
pub fn import_slots(bytes: &[u8]) -> ImportSlots {
    let mut out = ImportSlots::default();
    let Some(img) = Image::parse(bytes) else { return out };
    let Some(tags) = dynamic_tags(&img) else { return out };
    let get = |t: u64| tags.iter().rev().find(|&&(tag, _)| tag == t).map(|&(_, v)| v);
    let (Some(symtab), Some(strtab)) = (get(DT_SYMTAB), get(DT_STRTAB)) else { return out };
    out.pltgot = get(DT_PLTGOT);
    let machine = img.u16at(18);
    let mips = matches!(machine, Some(object::elf::EM_MIPS | object::elf::EM_MIPS_RS3_LE));
    if machine == Some(object::elf::EM_PPC) {
        out.ppc_got = get(object::elf::DT_PPC_GOT as u64);
    }
    let abi_syment: u64 = if img.is64 { 24 } else { 16 };
    let syment = get(DT_SYMENT).filter(|&s| s >= abi_syment).unwrap_or(abi_syment);
    // `st_info` and `st_shndx` sit at 12 and 14 in `Elf32_Sym`, 4 and 6 in `Elf64_Sym`.
    let (info_at, shndx_at) = if img.is64 { (4, 6) } else { (12, 14) };
    let symbol = |index: u64| {
        let off = index.checked_mul(syment).and_then(|d| symtab.checked_add(d)).and_then(|v| img.off_of(v))?;
        Some((img.bytes.get(off.checked_add(info_at)?).copied()?, img.u16at(off.checked_add(shndx_at)?)?))
    };
    let name_of = |index: u64| {
        let off = index.checked_mul(syment).and_then(|d| symtab.checked_add(d)).and_then(|v| img.off_of(v))?;
        let name = strtab.checked_add(u64::from(img.u32at(off)?)).and_then(|v| img.cstr_at(v))?;
        (!name.is_empty()).then(|| super::elf_plt::strip_version(name))
    };
    let imported_function = |index: u64| {
        symbol(index).is_some_and(|(info, shndx)| {
            shndx == object::elf::SHN_UNDEF && matches!(info & 0xf, object::elf::STT_FUNC | object::elf::STT_NOTYPE)
        })
    };
    // MIPS64 little-endian stores `r_sym` in the low word of `r_info`.
    let sym_of = |info: u64| match (img.is64, mips && img.le) {
        (false, _) => info >> 8,
        (true, true) => info & 0xffff_ffff,
        (true, false) => info >> 32,
    };
    let kind_of = |info: u64| match (img.is64, mips) {
        (false, _) => (info & 0xff) as u32,
        (true, true) if img.le => (info >> 56) as u32,
        (true, true) => (info & 0xff) as u32,
        (true, false) => info as u32,
    };
    let arch = object::File::parse(bytes).map(|f| f.architecture()).ok();
    let jmprel = match get(DT_PLTREL) {
        Some(DT_RELA) => Some(true),
        Some(DT_REL) => Some(false),
        _ => None,
    };
    if let (Some(rela), Some(base), Some(size)) = (jmprel, get(DT_JMPREL), get(DT_PLTRELSZ)) {
        visit_reloc_table(&img, base, size, rela, &mut |_, slot, info, _| {
            let index = sym_of(info);
            if index != 0 {
                out.slots.insert(slot);
                if let Some(name) = name_of(index) {
                    out.names.entry(slot).or_insert(name);
                }
            }
        });
    }
    for (base, size, rela) in [(get(DT_RELA), get(DT_RELASZ), true), (get(DT_REL), get(DT_RELSZ), false)] {
        let (Some(base), Some(size)) = (base, size) else { continue };
        visit_reloc_table(&img, base, size, rela, &mut |_, slot, info, addend| {
            let index = sym_of(info);
            // Outside the PLT table, only a relocation storing the symbol's own
            // address (`GLOB_DAT`-like, no addend, explicit or in the slot) makes
            // an import slot; `ext + 8` is not `ext`.
            let pointer = arch.is_some_and(|a| super::elf_plt::undefined::pointer_relocation(a, kind_of(info)));
            let implicit = if rela { 0 } else { img.off_of(slot).and_then(|off| img.wordat(off)).unwrap_or(0) };
            if index != 0 && pointer && addend == 0 && implicit == 0 && imported_function(index) {
                out.slots.insert(slot);
                if let Some(name) = name_of(index) {
                    out.names.entry(slot).or_insert(name);
                }
            }
        });
    }
    let (Some(got), Some(local), Some(gotsym), Some(symtabno)) = (
        out.pltgot.filter(|_| mips),
        get(object::elf::DT_MIPS_LOCAL_GOTNO as u64),
        get(object::elf::DT_MIPS_GOTSYM as u64),
        get(object::elf::DT_MIPS_SYMTABNO as u64),
    ) else {
        return out;
    };
    let word: u64 = if img.is64 { 8 } else { 4 };
    out.mips_got = Some((got, local, gotsym, word));
    // A corrupt count must not walk past the file.
    let end = symtabno.min(gotsym.saturating_add(img.bytes.len() as u64 / syment));
    for index in gotsym..end {
        let slot = local
            .checked_add(index - gotsym)
            .and_then(|entry| entry.checked_mul(word))
            .and_then(|delta| got.checked_add(delta));
        if let Some(slot) = slot.filter(|_| imported_function(index)) {
            out.slots.insert(slot);
            if let Some(name) = name_of(index) {
                out.names.entry(slot).or_insert(name);
            }
        }
    }
    out
}

/// Shared REL/RELA traversal for symbol naming and import binding.
fn visit_relocations(img: &Image, get: &impl Fn(u64) -> Option<u64>, mut visit: impl FnMut(usize, u64, u64, u64)) {
    // `DT_JMPREL` is read first because its `JUMP_SLOT` entries are the stub
    // targets and `DT_RELA`/`DT_REL` may cover the same slots in a `-z now` image
    // whose linker folded the two tables.  `DT_PLTREL` says which of the two entry
    // layouts it uses and is mandatory beside it; guessing reads an `r_offset` out
    // of the middle of a different field, so an image without it is skipped.
    let jmprel = match get(DT_PLTREL) {
        Some(DT_RELA) => (get(DT_JMPREL), get(DT_PLTRELSZ), true),
        Some(DT_REL) => (get(DT_JMPREL), get(DT_PLTRELSZ), false),
        _ => (None, None, true),
    };
    for (base, size, rela) in
        [jmprel, (get(DT_RELA), get(DT_RELASZ), true), (get(DT_REL), get(DT_RELSZ), false)]
    {
        let (Some(base), Some(size)) = (base, size) else {
            continue;
        };
        visit_reloc_table(img, base, size, rela, &mut visit);
    }

}

/// The `(d_tag, d_un)` pairs of the `PT_DYNAMIC` segment, up to `DT_NULL`.
fn dynamic_tags(img: &Image) -> Option<Vec<(u64, u64)>> {
    let (_, _, off, _, filesz) = *img.phdrs.iter().find(|&&(t, ..)| t == PT_DYNAMIC)?;
    let off = usize::try_from(off).ok()?;
    let filesz = usize::try_from(filesz).ok()?;
    let entsz = if img.is64 { 16 } else { 8 };
    let mut out = Vec::new();
    let mut at = off;
    while at + entsz <= off.checked_add(filesz)? && at + entsz <= img.bytes.len() {
        let tag = img.wordat(at)?;
        let val = img.wordat(at + entsz / 2)?;
        if tag == DT_NULL {
            break;
        }
        out.push((tag, val));
        at += entsz;
    }
    Some(out)
}

/// Visit each complete relocation's file offset, slot, info and explicit addend.
fn visit_reloc_table(img: &Image, base: u64, size: u64, rela: bool, visit: &mut impl FnMut(usize, u64, u64, u64)) {
    let entsz: u64 = match (img.is64, rela) {
        (true, true) => 24,
        (true, false) => 16,
        (false, true) => 12,
        (false, false) => 8,
    };
    let n = size / entsz;
    // A corrupt `DT_*SZ` must not turn into an unbounded walk; no real table has
    // more entries than the file has bytes to hold them.
    let n = n.min(img.bytes.len() as u64 / entsz.max(1));
    for i in 0..n {
        let Some(off) = i.checked_mul(entsz).and_then(|d| base.checked_add(d)).and_then(|v| img.off_of(v))
        else {
            return;
        };
        let (Some(r_offset), Some(r_info)) =
            (img.wordat(off), img.wordat(off + if img.is64 { 8 } else { 4 }))
        else {
            return;
        };
        let addend = if rela {
            let Some(value) = img.wordat(off + if img.is64 {16} else {8}) else { return };
            value
        } else { 0 };
        visit(off, r_offset, r_info, addend);
    }
}

mod bindings;
pub(crate) use bindings::{bindings, Bindings};

#[cfg(test)]
mod tests;
