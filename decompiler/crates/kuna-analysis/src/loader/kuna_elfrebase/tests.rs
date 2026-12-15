use object::read::{Object, ObjectSection, ObjectSegment, ObjectSymbol};

use super::rebase;

const BASE: u64 = 0x40_0000;

fn crate_fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn repo_fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/../../../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// Every address the `object` view reports moves by exactly `BASE - lowest`.
fn assert_shifted(bytes: Vec<u8>) {
    let before = object::File::parse(&*bytes).unwrap();
    let lowest = before.segments().map(|s| s.address()).min().unwrap();
    let delta = BASE - lowest;
    let (out, note) = rebase(bytes.clone(), BASE);
    assert!(note.unwrap().contains("rebased"));
    let after = object::File::parse(&*out).unwrap();
    assert_eq!(after.entry(), before.entry() + delta, "entry");
    assert_eq!(after.segments().map(|s| s.address()).min(), Some(BASE), "lowest PT_LOAD");
    for (b, a) in before.sections().zip(after.sections()) {
        let moved = if b.address() != 0 { b.address() + delta } else { 0 };
        assert_eq!(a.address(), moved, "section {:?}", b.name());
    }
    let pairs = before.symbols().zip(after.symbols()).chain(before.dynamic_symbols().zip(after.dynamic_symbols()));
    for (b, a) in pairs {
        if b.is_definition() && b.kind() != object::SymbolKind::Tls && b.address() != 0 {
            assert_eq!(a.address(), b.address() + delta, "symbol {:?}", b.name());
        }
    }
    let relocs = |f: &object::File| -> Vec<u64> {
        f.dynamic_relocations().map(|r| r.map(|(off, _)| off).collect()).unwrap_or_default()
    };
    let moved: Vec<u64> = relocs(&before).iter().map(|o| o + delta).collect();
    assert_eq!(relocs(&after), moved, "dynamic relocation places");
}

#[test]
fn a_pie_moves_whole() {
    assert_shifted(crate_fixture("aif_gap_x86_64"));
    assert_shifted(crate_fixture("i386_pie_nl"));
    assert_shifted(crate_fixture("gotcall_aarch64"));
    assert_shifted(crate_fixture("arm_exception_end_le32"));
    assert_shifted(repo_fixture("mips-import-flow/flow-mips32r2-be-local-plain.so"));
    assert_shifted(repo_fixture("mips-float-arguments/n64.so"));
}

#[test]
fn a_relative_relocation_takes_the_new_base() {
    let bytes = crate_fixture("aif_gap_x86_64");
    let addends = |b: &[u8]| -> Vec<i64> {
        let f = object::File::parse(b).unwrap();
        f.dynamic_relocations().unwrap()
            .filter(|(_, r)| r.flags() == object::RelocationFlags::Elf { r_type: object::elf::R_X86_64_RELATIVE })
            .map(|(_, r)| r.addend())
            .collect()
    };
    let before = addends(&bytes);
    assert!(!before.is_empty());
    let after = addends(&rebase(bytes, BASE).0);
    assert_eq!(after, before.iter().map(|a| a + BASE as i64).collect::<Vec<_>>());
}

#[test]
fn the_mips_got_folds_the_same_slots_at_the_new_base() {
    let bytes = repo_fixture("mips-import-flow/flow-mips32r2-be-local-plain.so");
    let before = super::super::kuna_mipsgot::const_ranges(&object::File::parse(&*bytes).unwrap());
    assert!(!before.is_empty());
    let out = rebase(bytes, BASE).0;
    let after = super::super::kuna_mipsgot::const_ranges(&object::File::parse(&*out).unwrap());
    assert_eq!(after, before.iter().map(|&(lo, hi)| (lo + BASE, hi + BASE)).collect::<Vec<_>>());
}

#[test]
fn only_et_dyn_moves() {
    let exec = repo_fixture("mips-float-arguments/n64.so");
    let (out, note) = rebase(exec.clone(), 0); // already at its lowest PT_LOAD
    assert_eq!(out, exec);
    assert!(note.is_none());
    let mut et_exec = crate_fixture("aif_gap_x86_64");
    et_exec[16] = 2;
    let (out, note) = rebase(et_exec.clone(), BASE);
    assert_eq!(out, et_exec);
    assert!(note.unwrap().contains("ET_EXEC"));
    let (out, note) = rebase(b"MZ not an elf, long enough to pass the length check..............".to_vec(), BASE);
    assert!(out.starts_with(b"MZ"));
    assert!(note.unwrap().contains("not an ELF"));
}

#[test]
fn every_mips_local_got_entry_moves_even_a_zero() {
    let bytes = repo_fixture("mips-import-flow/flow-mips32r2-be-local-plain.so");
    let words = |b: &[u8], name: &str| -> Vec<u32> {
        let f = object::File::parse(b).unwrap();
        let data = f.section_by_name(name).unwrap().data().unwrap().to_vec();
        data.chunks(4).map(|w| u32::from_be_bytes(w.try_into().unwrap())).collect()
    };
    let dynamic = words(&bytes, ".dynamic");
    let local = dynamic.chunks(2).find(|e| e[0] == 0x7000_000a).unwrap()[1] as usize;
    let before = words(&bytes, ".got");
    assert!(before[1..local].contains(&0), "the fixture has a zero local entry");
    let rebased = rebase(bytes.clone(), BASE).0;
    let xhash = |b: &[u8]| words(b, ".dynamic").chunks(2).find(|e| e[0] == 0x7000_0036).unwrap()[1];
    assert_eq!(xhash(&rebased), xhash(&bytes) + BASE as u32, "DT_MIPS_XHASH");
    let after = words(&rebased, ".got");
    for i in 1..local {
        if !(i == 1 && before[1] & 0x8000_0000 != 0) {
            assert_eq!(after[i], before[i] + BASE as u32, "local GOT entry {i}");
        }
    }
}

#[test]
fn a_base_past_the_address_space_is_refused() {
    let bytes = crate_fixture("i386_pie_nl");
    let (out, note) = rebase(bytes.clone(), 0x1_0040_0000);
    assert_eq!(out, bytes);
    assert!(note.unwrap().contains("32-bit"));
    let (out, note) = rebase(bytes.clone(), 0xffff_f000);
    assert_eq!(out, bytes, "the image would wrap past 4 GiB");
    assert!(note.unwrap().contains("ignored"));
}

#[test]
fn an_image_may_end_at_the_top_of_the_address_space() {
    let bytes = crate_fixture("gotcall_x86_64");
    let f = object::File::parse(&*bytes).unwrap();
    let span = f.segments().map(|s| s.address() + s.size()).max().unwrap();
    let (_, note) = rebase(bytes.clone(), 0u64.wrapping_sub(span));
    assert!(note.unwrap().contains("rebased"), "ends exactly at 2^64");
    let (_, note) = rebase(bytes, 0u64.wrapping_sub(span) + 0x1000);
    assert!(note.unwrap().contains("ignored"), "one page past 2^64");
}

/// Corrupt header words, `.dynamic` values and the GNU hash header one at a
/// time with extreme values: the rebase must neither panic nor run long.
#[test]
fn a_corrupt_header_neither_panics_nor_hangs() {
    let inputs = [
        crate_fixture("aif_gap_x86_64"),
        crate_fixture("i386_pie_nl"),
        repo_fixture("mips-import-flow/flow-mips32r2-be-local-plain.so"),
        repo_fixture("mips-float-arguments/n64.so"),
    ];
    let extremes = |len: u64| [0, 1, 2, 0xff, len - 1, len, len + 1, u32::MAX as u64 - 1, u32::MAX as u64, 1 << 40, u64::MAX - 1, u64::MAX];
    let mut failures = Vec::new();
    std::panic::set_hook(Box::new(|_| {}));
    for bytes in inputs {
        let f = object::File::parse(&*bytes).unwrap();
        let w = if f.is_64() { 8 } else { 4 };
        let le = f.is_little_endian();
        let mut fields: Vec<(usize, usize)> = (16..if w == 8 { 64 } else { 52 }).step_by(2).map(|o| (o, 2)).collect();
        fields.extend((16..64).step_by(4).map(|o| (o, 4)));
        fields.extend((16..64).step_by(8).map(|o| (o, 8)));
        for name in [".dynamic", ".gnu.hash", ".hash"] {
            if let Some((off, size)) = f.section_by_name(name).and_then(|s| s.file_range()) {
                fields.extend((off..off + size.min(0x200)).step_by(w).map(|o| (o as usize, w)));
            }
        }
        let phoff = super::read_uint(&bytes, if w == 8 { 32 } else { 28 }, w, le) as usize;
        fields.extend((phoff..phoff + 0x100).step_by(4).map(|o| (o, 4)));
        let start = std::time::Instant::now();
        for &(off, width) in &fields {
            for v in extremes(bytes.len() as u64) {
                let mut m = bytes.clone();
                super::write_uint(&mut m, off, width, le, v);
                let t = std::time::Instant::now();
                if std::panic::catch_unwind(|| rebase(m, BASE)).is_err() {
                    failures.push(format!("panic: field {off:#x}/{width} = {v:#x}"));
                } else if t.elapsed().as_millis() >= 500 {
                    failures.push(format!("slow: field {off:#x}/{width} = {v:#x} took {:?}", t.elapsed()));
                }
            }
        }
        for cut in (0..bytes.len()).step_by(bytes.len() / 97 + 1) {
            if std::panic::catch_unwind(|| rebase(bytes[..cut].to_vec(), BASE)).is_err() {
                failures.push(format!("panic: truncated to {cut:#x}"));
            }
        }
        eprintln!("{} mutations in {:?}", fields.len() * 12, start.elapsed());
    }
    let _ = std::panic::take_hook();
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures[..failures.len().min(25)].join("\n"));
}

#[test]
fn android_relr_moves_and_an_unaligned_move_is_refused() {
    let bytes = crate_fixture("dataptrs_arch_x86_64_androidrelr.so");
    // A slot DT_ANDROID_RELR covers; the rebase rewrites values, never file offsets.
    let f = object::File::parse(&*bytes).unwrap();
    let seg = f.segments().find(|s| (s.address()..s.address() + s.size()).contains(&0x3650)).unwrap();
    let at = (seg.file_range().0 + 0x3650 - seg.address()) as usize;
    let word = |b: &[u8]| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let (out, _) = rebase(bytes.clone(), BASE);
    assert_eq!(word(&out), word(&bytes) + BASE, "DT_ANDROID_RELR slot");
    let (out, note) = rebase(bytes.clone(), BASE + 1);
    assert_eq!(out, bytes);
    assert!(note.unwrap().contains("alignment"));
}

#[test]
fn a_move_keeps_the_segments_alignment() {
    let bytes = crate_fixture("copiedconst_a64_le.so"); // PT_LOAD p_align 0x10000
    let (out, note) = rebase(bytes.clone(), 0x40_1000);
    assert_eq!(out, bytes);
    assert!(note.unwrap().contains("0x10000 segment alignment"));
    assert!(rebase(bytes, 0x41_0000).1.unwrap().contains("rebased"));
}

#[test]
fn alignment_past_a_page_size_does_not_refuse_a_base() {
    // 2 MiB-aligned x86-64: Ghidra's 0x100000 is a whole number of 64 KiB pages.
    let two_mib = crate_fixture("regglobal_fmt_x86_64");
    assert!(rebase(two_mib, 0x10_0000).1.unwrap().contains("rebased"));
    // A damaged p_align does not block angr's base.
    let mut bytes = crate_fixture("aif_gap_x86_64");
    let phoff = super::read_uint(&bytes, 32, 8, true) as usize;
    let first_load = (0..64).map(|i| phoff + i * 56).find(|&ph| super::read_uint(&bytes, ph, 4, true) == 1).unwrap();
    super::write_uint(&mut bytes, first_load + 48, 8, true, 1 << 63);
    assert!(rebase(bytes, BASE).1.unwrap().contains("rebased"));
}

/// Every address the DWARF resolves to, after gimli applies unit bases,
/// base-address entries and offset pairs: subprogram `low_pc` by name, unit
/// and DIE ranges, location-list ranges and line rows. Empty spans (which a
/// writer may drop) and spans or line sequences that start inside the ELF and
/// program headers are left out: no code lives there, and that is where a
/// linker's 0 tombstone for discarded code, plus offsets, points.
#[derive(Debug, PartialEq)]
struct Resolved {
    functions: std::collections::BTreeMap<String, u64>,
    ranges: Vec<(u64, u64)>,
    locations: Vec<(u64, u64)>,
    lines: Vec<u64>,
}

fn resolve_dwarf(bytes: &[u8]) -> Resolved {
    let f = object::File::parse(bytes).unwrap();
    let (w, le) = (if f.is_64() { 8 } else { 4 }, f.is_little_endian());
    let phoff = super::read_uint(bytes, if w == 8 { 32 } else { 28 }, w, le);
    let headers = phoff + super::read_uint(bytes, if w == 8 { 56 } else { 44 }, 2, le) * super::read_uint(bytes, if w == 8 { 54 } else { 42 }, 2, le);
    let low = f.segments().map(|s| object::read::ObjectSegment::address(&s)).min().unwrap();
    let code = |a: u64| a >= headers && a.wrapping_sub(low) >= headers;
    let endian = if f.is_little_endian() { gimli::RunTimeEndian::Little } else { gimli::RunTimeEndian::Big };
    let data = |id: gimli::SectionId| -> Result<gimli::EndianSlice<gimli::RunTimeEndian>, gimli::Error> {
        let d = f.section_by_name(id.name()).and_then(|s| s.data().ok()).unwrap_or(&[]);
        Ok(gimli::EndianSlice::new(d, endian))
    };
    let dwarf = gimli::Dwarf::load(data).unwrap();
    let mut r = Resolved { functions: Default::default(), ranges: vec![], locations: vec![], lines: vec![] };
    let mut units = dwarf.units();
    while let Some(header) = units.next().unwrap() {
        let unit = dwarf.unit(header).unwrap();
        let mut ur = dwarf.unit_ranges(&unit).unwrap();
        while let Some(x) = ur.next().unwrap() {
            if code(x.begin) && x.begin != x.end {
                r.ranges.push((x.begin, x.end));
            }
        }
        let mut entries = unit.entries();
        while let Some(e) = entries.next_dfs().unwrap() {
            let mut dr = dwarf.die_ranges(&unit, e).unwrap();
            while let Some(x) = dr.next().unwrap() {
                if code(x.begin) && x.begin != x.end {
                    r.ranges.push((x.begin, x.end));
                }
            }
            // Either form: a section offset, or a DWARF 5 loclistx index.
            if let Some(mut locs) = e.attr_value(gimli::DW_AT_location).and_then(|v| dwarf.attr_locations(&unit, v).unwrap()) {
                while let Some(l) = locs.next().unwrap() {
                    if code(l.range.begin) && l.range.begin != l.range.end {
                        r.locations.push((l.range.begin, l.range.end));
                    }
                }
            }
            if e.tag() == gimli::DW_TAG_subprogram {
                let low = e.attr_value(gimli::DW_AT_low_pc).and_then(|v| dwarf.attr_address(&unit, v).ok().flatten());
                let name = e.attr_value(gimli::DW_AT_name).and_then(|v| dwarf.attr_string(&unit, v).ok());
                if let (Some(low), Some(name)) = (low, name) {
                    r.functions.insert(name.to_string_lossy().into_owned(), low);
                }
            }
        }
        if let Some(program) = unit.line_program.clone() {
            let mut rows = program.rows();
            let mut start = None;
            while let Some((_, row)) = rows.next_row().unwrap() {
                if code(*start.get_or_insert(row.address())) {
                    r.lines.push(row.address());
                }
                if row.end_sequence() {
                    start = None;
                }
            }
        }
    }
    r
}

#[test]
fn dwarf_addresses_move_with_the_image() {
    // GCC DWARF 4 with a mid-sequence DW_LNE_set_address; clang DWARF 5 with
    // loclistx; big-endian MIPS32 DWARF 5 with a 0-tombstoned function; Rust.
    for (name, bytes) in [
        ("regglobal_fmt_x86_64", crate_fixture("regglobal_fmt_x86_64")),
        ("narrowload_dwarf_clang_O2_x86_64", crate_fixture("narrowload_dwarf_clang_O2_x86_64")),
        ("calls-hard.so", repo_fixture("mips-import-flow/abi/calls-hard.so")),
        ("rust_probestack_x86_64", crate_fixture("rust_probestack_x86_64")),
    ] {
        let before = resolve_dwarf(&bytes);
        assert!(!before.functions.is_empty() && !before.ranges.is_empty() && !before.lines.is_empty(), "{name}");
        let (out, note) = rebase(bytes, BASE);
        assert!(note.unwrap().contains("DWARF rewritten"));
        let moved = |a: u64| a + BASE; // a tombstoned 0 moves too: kuna's output is uniformly shifted
        let expected = Resolved {
            functions: before.functions.iter().map(|(n, &a)| (n.clone(), moved(a))).collect(),
            ranges: before.ranges.iter().map(|&(b, e)| (moved(b), moved(e))).collect(),
            locations: before.locations.iter().map(|&(b, e)| (moved(b), moved(e))).collect(),
            lines: before.lines.iter().map(|&a| moved(a)).collect(),
        };
        let got = resolve_dwarf(&out);
        let diff = |what: &str, g: Vec<String>, e: Vec<String>| {
            let bad: Vec<_> = g.iter().zip(&e).filter(|(g, e)| g != e).take(4).collect();
            assert!(g.len() == e.len() && bad.is_empty(), "{name} {what}: {} vs {} entries, first differences (got, want) {bad:?}", g.len(), e.len());
        };
        let fmt = |v: &[(u64, u64)]| v.iter().map(|(b, e)| format!("{b:#x}-{e:#x}")).collect::<Vec<_>>();
        diff("functions", got.functions.iter().map(|(n, a)| format!("{n}@{a:#x}")).collect(), expected.functions.iter().map(|(n, a)| format!("{n}@{a:#x}")).collect());
        diff("ranges", fmt(&got.ranges), fmt(&expected.ranges));
        diff("locations", fmt(&got.locations), fmt(&expected.locations));
        diff("lines", got.lines.iter().map(|a| format!("{a:#x}")).collect(), expected.lines.iter().map(|a| format!("{a:#x}")).collect());
    }
}

#[test]
fn a_loaded_debug_section_is_image_data() {
    let bytes = crate_fixture("rust_fmt_io_x86_64"); // SHF_ALLOC .debug_gdb_scripts, no DWARF
    let (out, _) = rebase(bytes.clone(), BASE);
    let section = |b: &[u8]| {
        let f = object::File::parse(b).unwrap();
        let s = f.section_by_name(".debug_gdb_scripts").unwrap();
        (s.kind(), s.data().unwrap().to_vec())
    };
    assert_eq!(section(&out), section(&bytes));
}

/// A DWARF 4 line program (64-bit addresses, one file) with the given
/// minimum instruction length, maximum operations per instruction and opcodes.
fn line_program(min_len: u8, max_ops: u8, ops: &[u8]) -> Vec<u8> {
    let mut header = vec![min_len, max_ops, 1, (-5i8) as u8, 14, 13];
    header.extend([0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]); // standard opcode lengths
    header.push(0); // no include directories
    header.extend(b"a.c\0\0\0\0");
    header.push(0); // end of file names
    let mut unit = 4u16.to_le_bytes().to_vec();
    unit.extend((header.len() as u32).to_le_bytes());
    unit.extend(header);
    unit.extend(ops);
    let mut out = (unit.len() as u32).to_le_bytes().to_vec();
    out.extend(unit);
    out
}

/// `(address, op_index, end_sequence)` of every row.
fn line_table(data: &[u8]) -> Vec<(u64, u64, bool)> {
    let debug_line = gimli::DebugLine::new(data, gimli::LittleEndian);
    let program = debug_line.program(gimli::DebugLineOffset(0), 8, None, None).unwrap();
    let mut rows = program.rows();
    let mut out = Vec::new();
    while let Some((_, row)) = rows.next_row().unwrap() {
        out.push((row.address(), row.op_index(), row.end_sequence()));
    }
    out
}

/// Rebuild `data`'s rows the way the DWARF rewrite does and read them back.
fn rebuilt(data: &[u8]) -> Vec<(u64, u64, bool)> {
    use gimli::write::{EndianVec, LineProgram, LineString};
    let debug_line = gimli::DebugLine::new(data, gimli::LittleEndian);
    let program = debug_line.program(gimli::DebugLineOffset(0), 8, None, None).unwrap();
    let encoding = gimli::Encoding { format: gimli::Format::Dwarf32, version: 4, address_size: 8 };
    let line_encoding = super::dwarf::byte_steps(program.header().line_encoding());
    let mut out = LineProgram::new(encoding, line_encoding, LineString::String(b".".to_vec()), None, LineString::String(b"a.c".to_vec()), None);
    let file = out.add_file(LineString::String(b"a.c".to_vec()), out.default_directory(), None);
    super::dwarf::line_rows(&mut out, &[file, file], program).unwrap();
    let mut written = gimli::write::DebugLine::from(EndianVec::new(gimli::LittleEndian));
    out.write(&mut written, encoding, &mut Default::default(), &mut Default::default()).unwrap();
    line_table(written.slice())
}

#[test]
fn line_rows_survive_the_rebuild() {
    let set_address = |a: u64| [&[0u8, 9, 2][..], &a.to_le_bytes()].concat();
    const COPY: u8 = 1;
    const END: [u8; 3] = [0, 1, 1];
    // Minimum instruction length 4, then DW_LNS_fixed_advance_pc 2: a row at 0x1002.
    let fixed = line_program(4, 1, &[set_address(0x1000), vec![COPY, 9, 2, 0, COPY, 2, 1], END.to_vec()].concat());
    // VLIW, two operations per instruction: the sequence ends at 0x1000[1].
    let vliw = line_program(1, 2, &[set_address(0x1000), vec![COPY, 2, 1], END.to_vec()].concat());
    for (name, data) in [("fixed_advance_pc", fixed), ("vliw", vliw)] {
        let source = line_table(&data);
        assert!(source.len() >= 2, "{name}: {source:x?}");
        assert_eq!(rebuilt(&data), source, "{name}");
    }
    assert_eq!(line_table(&line_program(4, 1, &[set_address(0x1000), vec![COPY, 9, 2, 0, COPY, 2, 1], END.to_vec()].concat()))[1].0, 0x1002);
}

#[test]
fn an_elf32_moves_down_with_its_dwarf() {
    // A 32-bit DWARF image linked at 0x800000, made by rebasing one up; moving it
    // down wraps the delta, which must still land every address in range.
    let bytes = repo_fixture("mips-import-flow/abi/calls-hard.so");
    let (high, _) = rebase(bytes.clone(), 0x80_0000);
    let (down, note) = rebase(high, BASE);
    assert!(note.unwrap().contains("DWARF rewritten"));
    assert_eq!(resolve_dwarf(&down), resolve_dwarf(&rebase(bytes, BASE).0));
}

#[test]
fn a_line_header_gimli_cannot_write_drops_the_dwarf() {
    let mut bytes = crate_fixture("castarith_enum_gcc_O0_x86_64");
    let f = object::File::parse(&*bytes).unwrap();
    let (off, _) = f.section_by_name(".debug_line").unwrap().file_range().unwrap();
    let line_range = off as usize + 16; // DWARF 5 header: after line_base
    assert_eq!((bytes[line_range - 1] as i8, bytes[line_range]), (-5, 14));
    bytes[line_range] = 5; // line_base + line_range == 0: legal to read, not to write
    let (_, note) = rebase(bytes, BASE);
    assert!(note.unwrap().contains("DWARF dropped"));
}
