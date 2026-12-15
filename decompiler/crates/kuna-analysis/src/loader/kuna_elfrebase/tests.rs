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
