//! Per-function `kind` classification (`"func"` | `"plt"` | `"thunk"`) — the
//! annotation the browser inventory folds import stubs and trampolines out of,
//! and the one `kuna decompile-graph` labels its function rows with.
//!
//! Shared here (rather than in either front-end) for the same reason
//! [`crate::project`] is: two surfaces answer "what kind of function is this"
//! and they must not answer it differently.
//!
//! A [`Classifier`] is built once per run from (a) an `object`-crate re-parse
//! of the binary bytes — the import-stub section ranges (`.plt` family /
//! Mach-O symbol stubs) and the imported-symbol name set — and (b) the deduped
//! function-entry list the engine reported. Per entry:
//!
//! * `"plt"`   — the entry VMA falls inside a stub section, or the name is an
//!   imported symbol. (kuna's function names are demangled; an import that
//!   only matches after demangling is caught by the range test instead.)
//!   Failing both, an ELF entry whose whole body loads an import slot and jumps
//!   through it ([`Classifier::import_stub_slot`]) — how a stub is known in an
//!   image without section headers.
//! * `"thunk"` — the entry's single instruction is a *lone jump*
//!   ([`ConsoleProgram::lone_jump_target`]): direct to another known function
//!   entry, or indirect (`jmp [mem]`) anywhere.
//! * `"func"`  — everything else (including any probe/parse failure —
//!   conservative).
//!
//! On ARM-family specs a Thumb entry VMA carries the mode bit; every range /
//! entry-set test masks it (`vma & !1`), the same normalization
//! `kuna_console::project::build_asm` applies to its labels.

use std::collections::{BTreeSet, HashSet};

use crate::engine::{ConsoleProgram, RawPcodeOp, RawPcodeVarnode};
use object::{Object, ObjectSection, ObjectSymbol};

/// ELF sections that hold import/linkage stubs (procedure-linkage tables).
const ELF_STUB_SECTIONS: &[&str] = &[".plt", ".plt.got", ".plt.sec", ".iplt", ".MIPS.stubs"];

/// Mach-O stub-section name fallbacks (used alongside the authoritative
/// `S_SYMBOL_STUBS` section-type flag).
const MACHO_STUB_SECTIONS: &[&str] = &[
    "__stubs",
    "__auth_stubs",
    "__symbol_stub",
    "__symbol_stub1",
    "__picsymbolstub4",
    "__stub_helper",
];

/// The per-run classification context (see the module doc).
pub struct Classifier {
    /// ARM-family spec ⇒ Thumb-bit normalization applies (`vma & !1`).
    arm: bool,
    /// `[start, end)` VMA ranges of the import-stub sections.
    stub_ranges: Vec<(u64, u64)>,
    /// Imported symbol names (ELF undefined dynamic symbols; Mach-O undefined
    /// symbols with one leading `_` stripped; PE `imports()`).
    imports: BTreeSet<String>,
    /// Every known function-entry VMA, Thumb-masked (the "ANOTHER entry"
    /// test for a direct lone jump).
    entries: BTreeSet<u64>,
    /// ELF import slots (relocated GOT/JMPREL slots), read from `PT_DYNAMIC`.
    slots: HashSet<u64>,
    /// The symbol name each slot is bound to.
    slot_names: std::collections::HashMap<u64, String>,
    /// Registers a stub may address its slot through, with their value at the
    /// stub: MIPS `$gp`, i386 `%ebx`.
    seeds: Vec<(Key, Val)>,
    /// MIPS lazy binding: the resolver slot `GOT[0]`, the `$t8` register a stub
    /// passes its symbol index in, and the index → slot map
    /// ([`ImportSlots::mips_got`](kuna_analysis::loader::elf_dynseg::ImportSlots)).
    lazy: Option<Lazy>,
    /// Pointer width in bytes (ELF class).
    word: u32,
}

/// See [`Classifier::lazy`].
struct Lazy {
    t7: Key,
    t8: Key,
    got: u64,
    local: u64,
    gotsym: u64,
    word: u64,
}

impl Classifier {
    /// Build the context: re-parse `binary`'s bytes with the `object` crate
    /// (already the LoadImage backend's parser — no new dependency) and
    /// normalize the engine's deduped entry list. Read through `read_image`, so
    /// a fat Mach-O is peeled to the same slice the load used rather than
    /// failing to parse. A missing/unparsable file
    /// degrades to empty ranges/imports (every entry then probes as
    /// `"thunk"`/`"func"`).
    pub fn new(prog: &ConsoleProgram, binary: &str, entries: impl Iterator<Item = u64>) -> Self {
        let bytes = kuna_analysis::loader::elf_shdr::read_image(binary).unwrap_or_default();
        match kuna_analysis::loadimage_object::parse_object(&*bytes) {
            Ok(file) => Classifier::from_object(prog, Some(&file), entries),
            Err(_) => Classifier::from_object(prog, None, entries),
        }
    }

    /// [`Self::new`] off an already-parsed image, for a caller that holds one.
    pub fn from_object(
        prog: &ConsoleProgram,
        file: Option<&object::File>,
        entries: impl Iterator<Item = u64>,
    ) -> Self {
        let arm = prog.description().starts_with("ARM");
        let normalize = |vma: u64| if arm { vma & !1 } else { vma };
        let entries: BTreeSet<u64> = entries.map(normalize).collect();

        let mut stub_ranges = Vec::new();
        let mut imports = BTreeSet::new();
        let (mut slots, mut seeds, mut lazy, mut word) = (HashSet::new(), Vec::new(), None, 8);
        let mut slot_names = std::collections::HashMap::new();
        if let Some(f) = file {
            collect_stub_ranges(f, &mut stub_ranges);
            collect_imports(f, &mut imports);
            // An image with section headers knows its stubs by section; keep its kinds.
            if let Some(bytes) = kuna_analysis::loader::elf_dynseg::elf_bytes(f).filter(|_| f.sections().next().is_none()) {
                let linkage = kuna_analysis::loader::elf_dynseg::import_slots(bytes);
                seeds = register_seeds(prog, linkage.pltgot, linkage.ppc_got);
                lazy = linkage.mips_got.and_then(|(got, local, gotsym, word)| {
                    Some(Lazy { t7: register_key(prog, "t7")?, t8: register_key(prog, "t8")?, got, local, gotsym, word })
                });
                // A lazy stub must hand the resolver its caller's `$ra`.
                if let Some(ra) = lazy.as_ref().and_then(|_| register_key(prog, "ra")) {
                    seeds.push((ra, Val::ReturnAddress));
                }
                slots = linkage.slots;
                slot_names = linkage
                    .names
                    .into_iter()
                    .map(|(slot, name)| (slot, String::from_utf8_lossy(&name).into_owned()))
                    .collect();
                word = if f.is_64() { 8 } else { 4 };
            }
        }
        Classifier { arm, stub_ranges, imports, entries, slots, slot_names, seeds, lazy, word }
    }

    /// Whether `vma` is a relocated import slot of an image without section headers.
    pub fn is_import_slot(&self, vma: u64) -> bool {
        self.slots.contains(&vma)
    }

    /// The symbol the relocation of import slot `vma` names.
    pub fn import_slot_name(&self, vma: u64) -> Option<&str> {
        self.slot_names.get(&vma).map(String::as_str)
    }

    /// The import slot the ELF entry at `vma` jumps through, when its whole
    /// body is that jump: straight-line code from the entry whose only flow is
    /// an indirect jump to the value loaded from a relocated import slot, with
    /// no call, conditional, return or store on the way. The slot address is
    /// tracked through the raw p-code of each instruction ([`step`]), so the
    /// test is the same on every architecture: an A32 `adr; add; ldr pc`, a
    /// Thumb `bx pc` prefix, an AArch64 `adrp; ldr; add; br`, a MIPS
    /// `lui; lw t9; jr t9` or `lw t9, off(gp); jr t9`, an x86 `jmp [slot]`,
    /// a PowerPC `lis; lwz; mtctr; bctr`. A MIPS lazy-binding stub
    /// (`lw t9, -0x7ff0(gp); move t7, ra; jalr t9; li t8, index`) calls the
    /// resolver in `GOT[0]` instead; its slot is the global GOT entry of the
    /// symbol index it passes in `$t8`. `None` off ELF or for anything else.
    pub fn import_stub_slot(&self, prog: &ConsoleProgram, vma: u64) -> Option<u64> {
        if self.slots.is_empty() {
            return None;
        }
        let mut probe = Probe { state: self.seeds.clone(), ..Probe::default() };
        let memory = |a, size| read_word(prog, a, size);
        let mode_bits = match prog.arch().archid.split(':').next() {
            Some("ARM" | "MIPS") => 1,
            Some("PowerPC") => 3,
            _ => 0,
        };
        let value_reg = |k: &Key| is_value_register(prog, k);
        let ctx = Ctx {
            slots: &self.slots,
            resolver: self.lazy.as_ref().map(|lazy| lazy.got),
            word: self.word,
            value_reg: &value_reg,
            mode_bits,
            memory: &memory,
        };
        let mut at = self.normalize(vma);
        for _ in 0..MAX_STUB_INSNS {
            // Advisory probe: a decode error or translator panic is "not a stub".
            let decoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prog.raw_pcode_at(at)));
            let (len, ops) = decoded.ok()?.ok()?;
            // An instruction with no p-code is a fence, a cache or barrier hint,
            // or a branch-target marker; only the marker (or a no-op) is linkage.
            if ops.is_empty() && !is_marker(prog, at) {
                return None;
            }
            match step(&mut probe, &ops, &ctx)? {
                Flow::Next => at = at.checked_add(u64::try_from(len).ok().filter(|&l| l > 0)?)?,
                Flow::Jump(target) => at = self.normalize(target),
                // A stub hands its caller's arguments on untouched: it writes no
                // parameter register of the calling convention.
                Flow::Slot(slot) => {
                    let clean = probe.dirty.is_empty()
                        && !passes_arguments(&probe, slot, &value_reg)
                        && !probe.wrote.iter().any(|k| is_parameter(prog, k));
                    return clean.then_some(slot);
                }
                // The lazy-binding protocol hands the resolver the caller's `$ra` in `$t7`.
                Flow::Lazy => {
                    let lazy = self.lazy.as_ref()?;
                    let t7 = probe.state.iter().rev().find(|(k, _)| *k == lazy.t7).map(|&(_, val)| val);
                    if probe.wrote.iter().any(|k| is_parameter(prog, k))
                        || !probe.dirty.is_empty()
                        || t7 != Some(Val::ReturnAddress)
                    {
                        return None;
                    }
                    let Some(&(_, Val::Const(index))) = probe.state.iter().rev().find(|(k, _)| *k == lazy.t8) else {
                        return None;
                    };
                    let entry = lazy.local.checked_add(index.checked_sub(lazy.gotsym)?)?;
                    let slot = lazy.got.checked_add(entry.checked_mul(lazy.word)?)?;
                    return self.slots.contains(&slot).then_some(slot);
                }
            }
        }
        None
    }

    /// Thumb-mask an ARM VMA (identity elsewhere).
    fn normalize(&self, vma: u64) -> u64 {
        if self.arm {
            vma & !1
        } else {
            vma
        }
    }

    /// Classify one function entry (see the module doc for the rules).
    pub fn kind(&self, prog: &ConsoleProgram, name: &str, vma: u64) -> &'static str {
        self.shape(prog, name, vma).0
    }

    /// [`Self::kind`], with the import slot when the slot probe
    /// ([`Self::import_stub_slot`]) is what made the entry a `"plt"`.
    pub fn shape(&self, prog: &ConsoleProgram, name: &str, vma: u64) -> (&'static str, Option<u64>) {
        let norm = self.normalize(vma);
        // An entry with no mapped bytes is an EXTERNAL — a relocatable object's
        // undefined symbol, bound to a synthetic address purely so a call to it
        // renders by name. It is a call that leaves this module and has no body
        // to show, which is what the `plt` group means here; the name test below
        // cannot catch it, since kuna's names are demangled
        // (`CellClass::Cell_Coord`) while the symbol table's are not.
        if !prog.vma_bytes_mapped(norm) {
            return ("plt", None);
        }
        if self.stub_ranges.iter().any(|&(s, e)| norm >= s && norm < e)
            || self.imports.contains(name)
        {
            return ("plt", None);
        }
        match prog.lone_jump_target(norm) {
            // Direct lone jump: a thunk only if it lands on ANOTHER known
            // function entry (a jump-to-self / jump-into-body is not one).
            Some(Some(target)) => {
                let t = self.normalize(target);
                if t != norm && self.entries.contains(&t) {
                    return ("thunk", None);
                }
            }
            // Indirect lone jump (`jmp [mem]`): a stub-shaped trampoline even
            // outside a recognized stub section.
            Some(None) => return ("thunk", None),
            None => {}
        }
        match self.import_stub_slot(prog, norm) {
            Some(slot) => ("plt", Some(slot)),
            None => ("func", None),
        }
    }
}

/// The most instructions an import stub may take to reach its jump: GNU ld's
/// A32 `--long-plt` entry takes four, a Thumb-prefixed one six, an AArch64 BTI
/// entry five.
const MAX_STUB_INSNS: usize = 6;

/// A storage location: space name, offset, size.
type Key = (String, u64, u32);

/// What the probe has learned so far along one stub.
#[derive(Default)]
struct Probe {
    /// What each location holds.
    state: Vec<(Key, Val)>,
    /// Registers (wider than a flag) left holding a value computed from the caller's state.
    dirty: Vec<Key>,
    /// Registers written and not read since.
    fresh: Vec<Key>,
    /// Every register written.
    wrote: Vec<Key>,
}

/// The image facts [`step`] reads.
#[derive(Clone, Copy)]
struct Ctx<'a> {
    slots: &'a HashSet<u64>,
    /// The MIPS lazy resolver slot, `GOT[0]`.
    resolver: Option<u64>,
    /// Pointer width in bytes.
    word: u32,
    /// Whether a register is a value register rather than a condition flag: wider
    /// than a byte, or a byte of a wider register (x86-64 `%al`).
    value_reg: &'a dyn Fn(&Key) -> bool,
    /// Address bits an indirect jump does not use as address: the ARM/MIPS ISA
    /// mode bit, PowerPC's two alignment bits; none elsewhere.
    mode_bits: u64,
    memory: &'a dyn Fn(u64, u32) -> Option<u64>,
}

/// What the probe knows a location holds.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Val {
    Const(u64),
    /// A number read out of the image.
    Loaded(u64),
    /// The pointer loaded from this import slot.
    Slot(u64),
    /// The MIPS lazy resolver, loaded from `GOT[0]`.
    Resolver,
    /// Computed from known values only, but nothing the probe follows (a mode
    /// flag, a condition).
    Derived,
    /// The caller's return address, as MIPS `$ra` holds it on entry.
    ReturnAddress,
}

/// How an instruction passes control on, as far as [`step`] is concerned.
#[derive(Debug, PartialEq)]
enum Flow {
    /// Falls through to the next instruction.
    Next,
    /// Jumps to a known code address (`bx pc`).
    Jump(u64),
    /// Jumps to the pointer loaded from this import slot.
    Slot(u64),
    /// Calls the MIPS lazy resolver.
    Lazy,
}

/// `$gp` on MIPS (`DT_PLTGOT + 0x7ff0`, the ABI's `_gp`), `%ebx` on i386 and
/// `r30` on 32-bit PowerPC (`_GLOBAL_OFFSET_TABLE_`): the GOT pointers a stub
/// inherits from its caller. A PowerPC `-fPIC` caller points `r30` into its own
/// `.got2` instead, which no stub can be read against.
fn register_seeds(prog: &ConsoleProgram, pltgot: Option<u64>, ppc_got: Option<u64>) -> Vec<(Key, Val)> {
    let archid = &prog.arch().archid;
    let (name, value) = match (pltgot, ppc_got) {
        (Some(got), _) if archid.starts_with("MIPS:") => ("gp", got.wrapping_add(0x7ff0)),
        (Some(got), _) if archid.starts_with("x86:LE:32:") => ("EBX", got),
        (_, Some(got)) if archid.starts_with("PowerPC:") => ("r30", got),
        _ => return Vec::new(),
    };
    register_key(prog, name).map(|key| (key, Val::Const(value))).into_iter().collect()
}

/// `endbr32`/`endbr64`, `bti` or a no-op: the instructions with no semantics a
/// linker puts in a stub.
fn is_marker(prog: &ConsoleProgram, vma: u64) -> bool {
    prog.disassemble_at(vma).is_ok_and(|(_, mnemonic, _)| {
        let mnemonic = mnemonic.to_ascii_lowercase();
        mnemonic.starts_with("endbr") || mnemonic == "bti" || mnemonic == "nop"
    })
}

/// See [`Ctx::value_reg`]. A condition flag is a register byte no wider register
/// of the processor spec contains.
fn is_value_register(prog: &ConsoleProgram, key: &Key) -> bool {
    if key.2 > 1 {
        return true;
    }
    let Some(space) = prog.arch().manage().get_space_by_name(&key.0) else { return false };
    [2u64, 4, 8].iter().any(|&width| {
        let base = key.1 & !(width - 1);
        !prog.arch().translate().get_exact_register_name(space, base, width as i32).is_empty()
    })
}

/// Whether `key` holds (part of) an input parameter of the default calling convention.
fn is_parameter(prog: &ConsoleProgram, key: &Key) -> bool {
    let arch = prog.arch();
    let (Some(model), Some(space)) = (arch.default_fp(), arch.manage().get_space_by_name(&key.0)) else {
        return false;
    };
    let at = kuna_base::address::Address::new(std::rc::Rc::clone(space), key.1);
    model.possible_input_param(&at, key.2 as i32)
}

fn register_key(prog: &ConsoleProgram, name: &str) -> Option<Key> {
    let reg = prog.arch().translate().get_register(name).ok()?;
    Some((reg.space.as_ref()?.get_name().to_string(), reg.offset, reg.size))
}

/// The `size`-byte word of the image at `vma`, in its byte order.
fn read_word(prog: &ConsoleProgram, vma: u64, size: u32) -> Option<u64> {
    let bytes = prog.read_bytes(vma, usize::try_from(size).ok().filter(|&n| (1..=8).contains(&n))?)?;
    let fold = |acc: u64, &b: &u8| acc << 8 | u64::from(b);
    Some(if prog.arch().translate().is_big_endian() {
        bytes.iter().fold(0, fold)
    } else {
        bytes.iter().rev().fold(0, fold)
    })
}

fn key(v: &RawPcodeVarnode) -> Key {
    (v.space.clone(), v.offset, v.size)
}

fn mask(value: u64, size: u32) -> u64 {
    if size >= 8 {
        value
    } else {
        value & ((1u64 << (size * 8)) - 1)
    }
}

/// The value `v` holds: a constant, an import slot named as a memory operand,
/// or what an earlier op of the stub wrote there.
fn read(state: &[(Key, Val)], v: &RawPcodeVarnode, slots: &HashSet<u64>, word: u32) -> Option<Val> {
    match v.space.as_str() {
        "const" => Some(Val::Const(v.offset)),
        "register" | "unique" => state.iter().rev().find(|(k, _)| *k == key(v)).map(|&(_, val)| val),
        // A whole pointer read straight from the slot (`jmp [slot]`); part of one is not it.
        _ => (v.size == word && slots.contains(&v.offset)).then_some(Val::Slot(v.offset)),
    }
}

/// Record `val` (or forget, with `None`) at `out`, dropping whatever overlapped it.
fn overlaps((space, off, size): &Key, v: &RawPcodeVarnode) -> bool {
    *space == v.space
        && *off < v.offset.saturating_add(u64::from(v.size))
        && v.offset < off.saturating_add(u64::from(*size))
}

/// Whether a stub ending in a jump through `slot` hands its target anything:
/// a register it wrote and never read again (`fresh`) still holds a number
/// other than the slot's address (an argument), or a value it computed. GNU
/// stubs leave only the slot's address behind (A32 `ip`, AArch64 `x16`, MIPS
/// `t8`), for the lazy resolver.
fn passes_arguments(probe: &Probe, slot: u64, value_reg: &dyn Fn(&Key) -> bool) -> bool {
    probe.fresh.iter().any(|k| {
        match probe.state.iter().rev().find(|(held, _)| held == k).map(|&(_, val)| val) {
            // A byte register set to a number is an argument too (x86-64 `%al`,
            // the vector count of a variadic call); a computed byte is a flag.
            Some(Val::Const(c) | Val::Loaded(c)) => c != slot,
            Some(Val::Derived) => value_reg(k),
            _ => false,
        }
    })
}

fn write(state: &mut Vec<(Key, Val)>, out: &RawPcodeVarnode, val: Option<Val>) {
    state.retain(|(k, _)| !overlaps(k, out));
    if let Some(val) = val {
        state.push((key(out), val));
    }
}

/// Run one instruction's raw p-code over `state`. `None` when the instruction
/// is anything a stub does not do: a call, return, conditional or unresolved
/// jump, or a store. Sets `dirty` when it leaves a register holding a value
/// computed from the caller's state (an argument it adjusts, a pointer it
/// dereferences): a function that does that and then jumps through a slot is a
/// tail call, not a stub.
///
/// `memory` reads a word of the image, for an address taken from a literal pool
/// (a MIPS16 PLT entry); a value read that way is [`Val::Loaded`], which may
/// address a slot but is never jumped to, since a pointer in the file is not
/// the one the loader leaves there. `resolver` is the MIPS `GOT[0]`: loading it
/// gives [`Val::Resolver`], and an indirect call to that is [`Flow::Lazy`].
fn step(probe: &mut Probe, ops: &[RawPcodeOp], ctx: &Ctx) -> Option<Flow> {
    let Probe { state, dirty, fresh, wrote } = probe;
    let Ctx { slots, resolver, word, value_reg, mode_bits, memory } = *ctx;
    // A user operation with no result does something the probe cannot see (a
    // cache flush); only the jump instruction's own ISA-mode switch may.
    let mut side_effect = false;
    for op in ops {
        for v in op.inputs.iter().filter(|v| v.space == "register") {
            fresh.retain(|k| !overlaps(k, v));
        }
        let input = |i: usize| op.inputs.get(i).and_then(|v| read(state, v, slots, word));
        // A number, and whether it came out of memory.
        let num = |i: usize| match input(i) {
            Some(Val::Const(c)) => Some((c, false)),
            Some(Val::Loaded(c)) => Some((c, true)),
            _ => None,
        };
        let number = |(value, loaded): (u64, bool)| if loaded { Val::Loaded(value) } else { Val::Const(value) };
        let unary = |f: &dyn Fn(u64) -> u64| num(0).map(|(a, l)| number((f(a), l)));
        let binary = |f: &dyn Fn(u64, u64) -> u64| {
            num(0).zip(num(1)).map(|((a, la), (b, lb))| number((f(a, b), la || lb)))
        };
        let pointer = |i: usize| matches!(input(i), Some(Val::Slot(_) | Val::Resolver));
        // A mask that clears only bits the jump ignores anyway (`mode_bits`).
        let mode_mask = |i: usize| {
            let size = op.output.as_ref().map_or(8, |out| out.size);
            matches!(input(i), Some(Val::Const(m)) if mask(!m, size) & !mode_bits == 0)
        };
        let val = match op.opcode {
            "BRANCHIND" => {
                return match input(0)? {
                    Val::Slot(slot) => Some(Flow::Slot(slot)),
                    Val::Const(target) => Some(Flow::Jump(target)),
                    Val::Loaded(_) | Val::Resolver | Val::Derived | Val::ReturnAddress => None,
                };
            }
            "CALLIND" if input(0) == Some(Val::Resolver) => return Some(Flow::Lazy),
            "BRANCH" | "CBRANCH" | "CALL" | "CALLIND" | "RETURN" | "STORE" => return None,
            // A direct memory write is a store too.
            _ if op.output.as_ref().is_some_and(|out| !matches!(out.space.as_str(), "register" | "unique")) => {
                return None;
            }
            "COPY" => input(0),
            "LOAD" => match num(1) {
                // Only a whole pointer is the import's address.
                Some((a, _)) if slots.contains(&a) => op.output.as_ref().filter(|out| out.size == word).map(|_| Val::Slot(a)),
                Some((a, _)) if resolver == Some(a) => op.output.as_ref().filter(|out| out.size == word).map(|_| Val::Resolver),
                Some((a, _)) => op.output.as_ref().and_then(|out| memory(a, out.size)).map(Val::Loaded),
                None => None,
            },
            "CALLOTHER" if op.output.is_none() => {
                side_effect = true;
                None
            }
            // An authentication or mode-bit clear hands back the pointer it was given.
            "CALLOTHER" => op.inputs.iter().skip(1).find_map(|v| match read(state, v, slots, word) {
                Some(Val::Slot(s)) => Some(Val::Slot(s)),
                _ => None,
            }),
            // Clearing a mode bit (`jr`, `bx`) keeps the pointer.
            "INT_AND" if pointer(1) && mode_mask(0) => input(1),
            "INT_AND" if pointer(0) && mode_mask(1) => input(0),
            "INT_ZEXT" if pointer(0) => input(0),
            "SUBPIECE" if pointer(0) && op.output.as_ref().is_some_and(|out| out.size >= word) => {
                input(0).filter(|_| num(1) == Some((0, false)))
            }
            // `move` is `or rd, rs, zero` (or `addu`): the value itself.
            "INT_OR" | "INT_ADD" | "INT_XOR" if num(1) == Some((0, false)) => input(0),
            "INT_OR" | "INT_ADD" | "INT_XOR" if num(0) == Some((0, false)) => input(1),
            "INT_ADD" => binary(&|a, b| a.wrapping_add(b)),
            "INT_SUB" => binary(&|a, b| a.wrapping_sub(b)),
            "INT_AND" => binary(&|a, b| a & b),
            "INT_OR" => binary(&|a, b| a | b),
            "INT_XOR" => binary(&|a, b| a ^ b),
            "INT_MULT" => binary(&|a, b| a.wrapping_mul(b)),
            "INT_LEFT" => binary(&|a, b| a.checked_shl(b as u32).unwrap_or(0)),
            "INT_RIGHT" => binary(&|a, b| a.checked_shr(b as u32).unwrap_or(0)),
            "SUBPIECE" => binary(&|a, b| a.checked_shr(8 * b as u32).unwrap_or(0)),
            "INT_ZEXT" => unary(&|a| a),
            "INT_2COMP" => unary(&|a| a.wrapping_neg()),
            "INT_NEGATE" => unary(&|a| !a),
            "INT_SEXT" => {
                let bits = 64 - 8 * op.inputs.first().map_or(8, |v| v.size.min(8));
                unary(&|a| (((a << bits) as i64) >> bits) as u64)
            }
            _ => None,
        };
        let known = op.inputs.iter().all(|v| read(state, v, slots, word).is_some());
        let val = val.or(known.then_some(Val::Derived));
        if let Some(out) = &op.output {
            // A one-byte register is a condition flag, which carries no argument.
            dirty.retain(|k| !overlaps(k, out));
            if val.is_none() && out.space == "register" && value_reg(&key(out)) {
                dirty.push(key(out));
            }
            if out.space == "register" {
                fresh.retain(|k| !overlaps(k, out));
                fresh.push(key(out));
                wrote.push(key(out));
            }
            let val = match val {
                Some(Val::Const(c)) => Some(Val::Const(mask(c, out.size))),
                Some(Val::Loaded(c)) => Some(Val::Loaded(mask(c, out.size))),
                other => other,
            };
            write(state, out, val);
        }
    }
    (!side_effect).then_some(Flow::Next)
}

/// The `[start, end)` VMA ranges of every import-stub section (nonzero size).
fn collect_stub_ranges(f: &object::File, out: &mut Vec<(u64, u64)>) {
    for s in f.sections() {
        let name = s.name().unwrap_or("");
        let is_stub = match f.format() {
            object::BinaryFormat::Elf => ELF_STUB_SECTIONS.contains(&name),
            object::BinaryFormat::MachO => {
                // The section-type flag is authoritative; the well-known stub
                // names are kept as a fallback.
                let flagged = matches!(
                    s.flags(),
                    object::SectionFlags::MachO { flags }
                        if flags & object::macho::SECTION_TYPE == object::macho::S_SYMBOL_STUBS
                );
                flagged || MACHO_STUB_SECTIONS.contains(&name)
            }
            _ => false, // PE: imports are reached via the IAT, not stub sections
        };
        if is_stub && s.size() > 0 {
            out.push((s.address(), s.address().saturating_add(s.size())));
        }
    }
}

/// The imported-symbol name set (per-format, see [`Classifier::imports`]).
fn collect_imports(f: &object::File, out: &mut BTreeSet<String>) {
    match f.format() {
        object::BinaryFormat::Elf => {
            for sym in f.dynamic_symbols() {
                if sym.is_undefined() {
                    if let Ok(name) = sym.name() {
                        if !name.is_empty() {
                            out.insert(name.to_string());
                        }
                    }
                }
            }
        }
        object::BinaryFormat::MachO => {
            for sym in f.symbols() {
                if sym.is_undefined() {
                    if let Ok(name) = sym.name() {
                        // Mach-O C symbols carry one leading underscore.
                        let name = name.strip_prefix('_').unwrap_or(name);
                        if !name.is_empty() {
                            out.insert(name.to_string());
                        }
                    }
                }
            }
        }
        object::BinaryFormat::Pe => {
            if let Ok(imports) = f.imports() {
                for imp in imports {
                    let name = String::from_utf8_lossy(imp.name()).into_owned();
                    if !name.is_empty() {
                        out.insert(name);
                    }
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vn(space: &str, offset: u64, size: u32) -> RawPcodeVarnode {
        RawPcodeVarnode { space: space.into(), offset, size }
    }

    fn op(opcode: &'static str, output: Option<RawPcodeVarnode>, inputs: Vec<RawPcodeVarnode>) -> RawPcodeOp {
        RawPcodeOp { opcode, output, inputs }
    }

    fn c(value: u64) -> RawPcodeVarnode {
        vn("const", value, 4)
    }

    fn reg(offset: u64) -> RawPcodeVarnode {
        vn("register", offset, 4)
    }

    /// Run whole instructions the way [`Classifier::import_stub_slot`] does.
    fn run(insns: &[Vec<RawPcodeOp>], slots: &[u64], memory: &dyn Fn(u64, u32) -> Option<u64>) -> (Option<Flow>, bool) {
        let slots: HashSet<u64> = slots.iter().copied().collect();
        let mut probe = Probe::default();
        let value_reg = |k: &Key| k.2 > 1;
        let ctx = Ctx { slots: &slots, resolver: Some(0x9000), word: 4, value_reg: &value_reg, mode_bits: 1, memory };
        for insn in insns {
            match step(&mut probe, insn, &ctx) {
                Some(Flow::Next) => continue,
                Some(Flow::Slot(slot)) => {
                    let dirty = !probe.dirty.is_empty() || passes_arguments(&probe, slot, &value_reg);
                    return (Some(Flow::Slot(slot)), dirty);
                }
                other => return (other, !probe.dirty.is_empty()),
            }
        }
        (Some(Flow::Next), !probe.dirty.is_empty())
    }

    fn no_memory(_: u64, _: u32) -> Option<u64> {
        None
    }

    /// GNU ld's A32 entry, as the ARM spec lifts it: `adr ip`, `add ip`, then a
    /// pre-indexed load into `pc` that clears the Thumb bit before jumping.
    #[test]
    fn an_a32_plt_entry_jumps_through_its_slot() {
        let ip = || reg(0x50);
        let insns = vec![
            vec![op("COPY", Some(ip()), vec![c(0x13f0)])],
            vec![
                op("INT_ADD", Some(ip()), vec![ip(), c(0xe000)]),
                // Condition flags from the caller's carry are not work.
                op("BOOL_AND", Some(vn("register", 0x68, 1)), vec![vn("register", 0x62, 1), c(1)]),
            ],
            vec![
                op("INT_ADD", Some(ip()), vec![ip(), c(0xdd4)]),
                op("LOAD", Some(vn("unique", 0xa7300, 4)), vec![vn("const", 3, 8), ip()]),
                op("INT_AND", Some(reg(0x5c)), vec![vn("unique", 0xa7300, 4), c(0xffff_fffe)]),
                op("BRANCHIND", None, vec![reg(0x5c)]),
            ],
        ];
        assert_eq!(run(&insns, &[0x101c4], &no_memory), (Some(Flow::Slot(0x101c4)), false));
        // The same code through a slot no relocation names is not an import stub.
        assert_eq!(run(&insns, &[0x101c8], &no_memory).0, None);
    }

    /// A function that adjusts an argument and then jumps through the GOT is a
    /// tail call: the jump resolves, but the stub is dirty.
    #[test]
    fn work_before_the_jump_makes_a_tail_call_not_a_stub() {
        let insns = vec![
            vec![op("INT_ADD", Some(reg(0x38)), vec![reg(0x38), c(1)])],
            vec![
                op("LOAD", Some(reg(0x0)), vec![vn("const", 3, 8), vn("const", 0x3fc0, 8)]),
                op("BRANCHIND", None, vec![reg(0x0)]),
            ],
        ];
        assert_eq!(run(&insns, &[0x3fc0], &no_memory), (Some(Flow::Slot(0x3fc0)), true));
    }

    /// `mov edi, 42; jmp [puts@GOT]` passes an argument: a wrapper, not a stub,
    /// although every value in it is known. A register left holding the slot's
    /// own address (A32 `ip` after `ldr pc, [ip, #x]!`) is the stub's linkage.
    #[test]
    fn a_constant_argument_makes_a_wrapper_not_a_stub() {
        let jump = || vec![
            op("LOAD", Some(reg(0x0)), vec![vn("const", 3, 8), vn("const", 0x3fc0, 8)]),
            op("BRANCHIND", None, vec![reg(0x0)]),
        ];
        let wrapper = vec![vec![op("COPY", Some(reg(0x38)), vec![c(42)])], jump()];
        assert_eq!(run(&wrapper, &[0x3fc0], &no_memory), (Some(Flow::Slot(0x3fc0)), true));
        let linkage = vec![vec![op("COPY", Some(reg(0x50)), vec![c(0x3fc0)])], jump()];
        assert_eq!(run(&linkage, &[0x3fc0], &no_memory), (Some(Flow::Slot(0x3fc0)), false));
    }

    /// Only a mask clearing a mode bit keeps the loaded pointer; any other mask
    /// makes a different address.
    #[test]
    fn only_a_mode_bit_mask_keeps_the_pointer() {
        let masked = |m: u64| vec![vec![
            op("LOAD", Some(vn("unique", 0x10, 4)), vec![vn("const", 3, 8), c(0x100)]),
            op("INT_AND", Some(reg(0x5c)), vec![vn("unique", 0x10, 4), c(m)]),
            op("BRANCHIND", None, vec![reg(0x5c)]),
        ]];
        assert_eq!(run(&masked(0xffff_fffe), &[0x100], &no_memory).0, Some(Flow::Slot(0x100)));
        assert_eq!(run(&masked(0xffff_0000), &[0x100], &no_memory).0, None);
        assert_eq!(run(&masked(0), &[0x100], &no_memory).0, None);
        // Half of a pointer (`mov eax, [slot]` on a 64-bit image) is not it.
        let truncated = vec![vec![
            op("LOAD", Some(vn("register", 0x0, 2)), vec![vn("const", 3, 8), c(0x100)]),
            op("BRANCHIND", None, vec![vn("register", 0x0, 2)]),
        ]];
        assert_eq!(run(&truncated, &[0x100], &no_memory).0, None);
    }

    /// A user operation with no result (`clflush`) is work unless it belongs to
    /// the jump itself, as the MIPS/ARM ISA-mode switch does.
    #[test]
    fn a_resultless_user_op_is_work_outside_the_jump() {
        let flush = vec![
            vec![op("CALLOTHER", None, vec![c(0x10), reg(0x38)])],
            vec![
                op("LOAD", Some(reg(0x0)), vec![vn("const", 3, 8), c(0x100)]),
                op("BRANCHIND", None, vec![reg(0x0)]),
            ],
        ];
        assert_eq!(run(&flush, &[0x100], &no_memory).0, None);
        let switch = vec![vec![
            op("LOAD", Some(reg(0x0)), vec![vn("const", 3, 8), c(0x100)]),
            op("CALLOTHER", None, vec![c(0x3e), vn("register", 0x69, 1)]),
            op("BRANCHIND", None, vec![reg(0x0)]),
        ]];
        assert_eq!(run(&switch, &[0x100], &no_memory).0, Some(Flow::Slot(0x100)));
    }

    /// A memory operand counts like a load: only a whole pointer read from the
    /// slot is the import, and writing memory directly is a store.
    #[test]
    fn direct_memory_operands_follow_the_load_and_store_rules() {
        let jump = |size: u32| vec![vec![
            op("COPY", Some(reg(0x0)), vec![vn("ram", 0x100, size)]),
            op("BRANCHIND", None, vec![reg(0x0)]),
        ]];
        assert_eq!(run(&jump(4), &[0x100], &no_memory).0, Some(Flow::Slot(0x100)));
        assert_eq!(run(&jump(2), &[0x100], &no_memory).0, None);
        let store = vec![vec![op("COPY", Some(vn("ram", 0x200, 1)), vec![c(1)])], jump(4).remove(0)];
        assert_eq!(run(&store, &[0x100], &no_memory).0, None);
    }

    /// A MIPS16 entry takes its slot's address from a literal pool. The word read
    /// out of the image addresses the slot, but is never itself jumped to.
    #[test]
    fn a_literal_pool_word_addresses_a_slot_but_is_not_a_target() {
        let memory = |a: u64, _| (a == 0x44a6fc).then_some(0x45bb44);
        let load_slot = vec![
            vec![op("LOAD", Some(reg(0x8)), vec![vn("const", 3, 8), c(0x44a6fc)])],
            vec![
                op("LOAD", Some(reg(0xc)), vec![vn("const", 3, 8), reg(0x8)]),
                op("BRANCHIND", None, vec![reg(0xc)]),
            ],
        ];
        assert_eq!(run(&load_slot, &[0x45bb44], &memory).0, Some(Flow::Slot(0x45bb44)));
        let jump_to_word = vec![vec![
            op("LOAD", Some(reg(0x8)), vec![vn("const", 3, 8), c(0x44a6fc)]),
            op("BRANCHIND", None, vec![reg(0x8)]),
        ]];
        assert_eq!(run(&jump_to_word, &[0x45bb44], &memory).0, None);
    }

    /// A MIPS lazy-binding stub calls the resolver in `GOT[0]`; a call or a
    /// store anywhere else ends the probe.
    #[test]
    fn only_the_resolver_call_and_slot_jumps_end_a_stub() {
        let lazy = vec![vec![
            op("LOAD", Some(reg(0x64)), vec![vn("const", 3, 8), c(0x9000)]),
            op("COPY", Some(reg(0x3c)), vec![reg(0x7c)]),
            op("CALLIND", None, vec![reg(0x64)]),
        ]];
        assert_eq!(run(&lazy, &[], &no_memory), (Some(Flow::Lazy), true));
        // Half of the resolver pointer (`lhu t9, ...`) is not the resolver.
        let partial = vec![vec![
            op("LOAD", Some(vn("register", 0x64, 2)), vec![vn("const", 3, 8), c(0x9000)]),
            op("CALLIND", None, vec![vn("register", 0x64, 2)]),
        ]];
        assert_eq!(run(&partial, &[], &no_memory).0, None);
        let call = vec![vec![
            op("LOAD", Some(reg(0x64)), vec![vn("const", 3, 8), c(0x100)]),
            op("CALLIND", None, vec![reg(0x64)]),
        ]];
        assert_eq!(run(&call, &[0x100], &no_memory).0, None);
        let store = vec![vec![op("STORE", None, vec![vn("const", 3, 8), c(0x100), c(0)])]];
        assert_eq!(run(&store, &[0x100], &no_memory).0, None);
    }
}
