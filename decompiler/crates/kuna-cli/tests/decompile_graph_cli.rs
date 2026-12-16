//! CLI contract checks for `kuna decompile-graph`.
//!
//! The ones that carry weight: an address in a PE's import table must not be
//! handed a decompiled body even when it is named explicitly, an address-taken
//! callee must still be an edge (or `main` is an orphan on every glibc ELF),
//! every edge endpoint must be a row in `functions`, `codeC` must be C, and two
//! runs of the same command must produce the same bytes.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().unwrap()
}

fn fixture(name: &str) -> String {
    repo_root()
        .join("decompiler/crates/kuna-analysis/tests/fixtures")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn specs() -> String {
    repo_root().join("specs").to_string_lossy().into_owned()
}

/// Run the graph command and return its document.
fn graph(args: &[&str]) -> String {
    run(args).0
}

/// [`graph`], keeping stderr, for the warnings the document itself cannot carry.
fn run(args: &[&str]) -> (String, String) {
    let specs = specs();
    let mut argv = vec!["decompile-graph"];
    argv.extend_from_slice(args);
    argv.extend_from_slice(&["--sleighpath", &specs]);
    let output = Command::new(env!("CARGO_BIN_EXE_kuna"))
        .args(&argv)
        .output()
        .expect("spawn kuna decompile-graph");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "decompile-graph failed: {stderr}");
    (String::from_utf8_lossy(&output.stdout).into_owned(), stderr.into_owned())
}

fn rows(document: &str, array: &str) -> Vec<Value> {
    let mut document: Value = serde_json::from_str(document).expect("valid graph JSON");
    match document.as_object_mut().expect("graph object").remove(array).expect("graph array") {
        Value::Array(rows) => rows,
        _ => panic!("{array} must be an array"),
    }
}

#[test]
fn the_document_carries_the_schema_and_both_arrays() {
    let stdout = graph(&[&fixture("fauxware"), "--label", "fixture-label"]);
    let parsed: Value = serde_json::from_str(&stdout).expect("valid graph JSON");
    assert_eq!(parsed.get("schemaVersion").and_then(Value::as_u64), Some(4));
    assert_eq!(parsed.pointer("/binary/label").and_then(Value::as_str), Some("fixture-label"));
    for key in [
        "\"schemaVersion\": 4",
        "\"label\": \"fixture-label\"",
        "\"analysisImageBase\": ",
        "\"functions\": [",
        "\"edges\": [",
        "\"kind\": ",
        "\"error\": ",
        "\"hasIndirectCalls\": ",
        "\"forwardsTo\": ",
        "\"callerAddress\": ",
        "\"calleeAddress\": ",
        "\"calleeOrder\": ",
    ] {
        assert!(stdout.contains(key), "missing {key} from:\n{stdout}");
    }
    assert!(!stdout.contains("\"address\": \"0x"), "addresses must be JSON numbers");
}

#[test]
fn a_file_export_writes_nothing_to_stdout() {
    let path = std::env::temp_dir().join(format!("kuna-decompile-graph-{}.json", std::process::id()));
    let output = Command::new(env!("CARGO_BIN_EXE_kuna"))
        .args([
            "decompile-graph",
            &fixture("fauxware"),
            "-o",
            path.to_str().unwrap(),
            "--sleighpath",
            &specs(),
        ])
        .output()
        .expect("spawn kuna decompile-graph");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "decompile-graph failed: {stderr}");
    assert!(output.stdout.is_empty(), "file output must not mix JSON into stdout");
    let document = std::fs::read_to_string(&path).expect("exported JSON file");
    let _ = std::fs::remove_file(path);
    assert!(document.contains("\"schemaVersion\": 4"));
}

/// A PE's import pointer slots are named, callable addresses in `.idata`. They
/// are not code, and lifting them produces a plausible-looking body out of a
/// pointer table — so the row says `import` and carries no C at all, and naming
/// one with `--addr` does not buy an exception
/// ([`an_explicitly_named_import_slot_still_gets_no_body`]).
#[test]
fn a_pe_import_slot_gets_a_label_not_a_body() {
    let stdout = graph(&[&fixture("pe_imports.exe")]);
    let rows = rows(&stdout, "functions");
    let imports: Vec<&Value> =
        rows.iter().filter(|r| r.get("kind").and_then(Value::as_str) == Some("import")).collect();
    assert!(
        !rows.iter().any(|r| r.get("kind").and_then(Value::as_str) == Some("data")),
        "every bodyless row in this fixture is a named import, not a data symbol"
    );
    assert!(!imports.is_empty(), "the fixture's import slots vanished from the inventory");
    for row in &imports {
        assert_eq!(row.get("codeC"), Some(&Value::Null), "invented a body:\n{row}");
        assert_eq!(row.get("assembly"), Some(&Value::Null), "invented a listing:\n{row}");
        assert_eq!(row.get("error"), Some(&Value::Null), "reported a failure:\n{row}");
    }
    assert!(
        imports.iter().any(|r| r.get("name").and_then(Value::as_str) == Some("DeleteCriticalSection")),
        "DeleteCriticalSection is a KERNEL32 import slot, not a function of this program"
    );
    // Every other row's body and listing arrive together.
    for row in &rows {
        if row.get("codeC") != Some(&Value::Null) {
            assert_ne!(row.get("assembly"), Some(&Value::Null), "C without asm:\n{row}");
        }
    }
}

/// Both ends of every edge must be rows of this document, or a consumer cannot
/// build the graph without a containment model of its own.
#[test]
fn every_edge_endpoint_is_a_function_row() {
    for name in ["pe_imports.exe", "fauxware", "plt_ppc64le"] {
        let stdout = graph(&[&fixture(name)]);
        let known: BTreeSet<u64> = rows(&stdout, "functions")
            .iter()
            .map(|row| row.get("address").and_then(Value::as_u64).expect("numeric function address"))
            .collect();
        for edge in rows(&stdout, "edges") {
            for end in ["callerAddress", "calleeAddress"] {
                let address = edge.get(end).and_then(Value::as_u64).expect("edge endpoint");
                assert!(known.contains(&address), "{name}: {end} {address} is not a function");
            }
            assert!(
                matches!(edge.get("kind").and_then(Value::as_str), Some("call" | "jump" | "data")),
                "{name}: unknown edge kind in {edge}"
            );
        }
    }
}

/// Two runs of one command must be byte-identical: the document is an input to
/// diffs and to caches downstream, and unordered iteration would silently break
/// both.
#[test]
fn two_runs_produce_the_same_bytes() {
    let first = graph(&[&fixture("pe_imports.exe")]);
    let second = graph(&[&fixture("pe_imports.exe")]);
    assert_eq!(first, second, "two runs disagreed");
}

/// A sharded graph names every synthesized structure as the serial one does:
/// `fb`, decided again by the convergence sweep, and `fc` share a structure
/// that `fa` cannot reach.
#[test]
fn a_sharded_graph_keeps_the_serial_structure_names() {
    let bin = fixture("structsynthchain_x86_64");
    let serial = graph(&[&bin, "--max-fn-seconds", "0"]);
    assert!(serial.contains("struct_1 *"), "the fixture stopped synthesizing:\n{serial}");
    for pool in [&["--jobs", "2", "--jobs-chunk", "1"][..], &["--jobs", "4"][..]] {
        let args = [&[bin.as_str(), "--max-fn-seconds", "0"][..], pool].concat();
        let (sharded, stderr) = run(&args);
        assert!(stderr.contains("[kuna --jobs] structsynth: "), "{pool:?}:\n{stderr}");
        assert_eq!(sharded, serial, "{pool:?} moved the document");
    }
}

/// The address-taken edge. `_start` never calls `main`; it loads its address and
/// hands it to `__libc_start_main`, which is the shape of every glibc program.
/// Dropping that reference leaves the one function an analyst opens the document
/// for with no caller at all.
#[test]
fn an_address_taken_callee_is_still_an_edge() {
    let stdout = graph(&[&fixture("fauxware")]);
    let functions = rows(&stdout, "functions");
    let address = |name: &str| {
        functions
            .iter()
            .find(|r| r.get("name").and_then(Value::as_str) == Some(name))
            .and_then(|r| r.get("address").and_then(Value::as_u64))
            .unwrap_or_else(|| panic!("{name} is not a row"))
    };
    let (start, main) = (address("_start"), address("main"));
    let edge = rows(&stdout, "edges")
        .into_iter()
        .find(|e| {
            e.get("callerAddress").and_then(Value::as_u64) == Some(start)
                && e.get("calleeAddress").and_then(Value::as_u64) == Some(main)
        })
        .expect("_start -> main is not in the edge list");
    assert_eq!(edge.get("kind").and_then(Value::as_str), Some("data"), "wrong kind: {edge}");
}

/// `forwardsTo` and the edge list are two views of one recovered veneer
/// relation. The function row points at its import slot, and that exact pair is
/// a jump edge so reachability can traverse it. PE already inventories the IAT
/// slot; ELF's loader names only the PLT veneer, so the graph must materialize a
/// GOT-slot import row from the decoded relation.
#[test]
fn forwarding_veneers_are_jump_edges_to_import_rows_on_pe_and_elf() {
    for (binary, veneer, slot) in [
        ("pe_noreturn_import.exe", 0x140001070u64, 0x140005038u64),
        ("aif_gap_x86_64", 0x1030, 0x3ff8),
    ] {
        let stdout = graph(&[&fixture(binary)]);
        let functions = rows(&stdout, "functions");
        let row = functions
            .iter()
            .find(|r| r.get("address").and_then(Value::as_u64) == Some(veneer))
            .unwrap_or_else(|| panic!("{binary}: import veneer row"));
        assert_eq!(
            row.get("forwardsTo").and_then(Value::as_u64),
            Some(slot),
            "{binary}: wrong forwarding row: {row}"
        );
        let slot_row = functions
            .iter()
            .find(|r| r.get("address").and_then(Value::as_u64) == Some(slot))
            .unwrap_or_else(|| panic!("{binary}: import slot row"));
        assert_eq!(slot_row.get("kind").and_then(Value::as_str), Some("import"), "{binary}: {slot_row}");

        let edge = rows(&stdout, "edges")
            .into_iter()
            .find(|e| {
                e.get("callerAddress").and_then(Value::as_u64) == Some(veneer)
                    && e.get("calleeAddress").and_then(Value::as_u64) == Some(slot)
            })
            .unwrap_or_else(|| panic!("{binary}: veneer -> import slot edge"));
        assert_eq!(edge.get("kind").and_then(Value::as_str), Some("jump"), "{binary}: {edge}");

        if binary == "aif_gap_x86_64" {
            let plt0 = 0x1020u64;
            let plt0_slot = 0x3fd0u64;
            let row = functions
                .iter()
                .find(|r| r.get("address").and_then(Value::as_u64) == Some(plt0_slot))
                .expect("ELF PLT0 fixed-slot target row");
            assert_eq!(row.get("kind").and_then(Value::as_str), Some("data"), "PLT0 target: {row}");
            let edge = rows(&stdout, "edges")
                .into_iter()
                .find(|e| {
                    e.get("callerAddress").and_then(Value::as_u64) == Some(plt0)
                        && e.get("calleeAddress").and_then(Value::as_u64) == Some(plt0_slot)
                })
                .expect("ELF PLT0 -> fixed-slot data edge");
            assert_eq!(edge.get("kind").and_then(Value::as_str), Some("jump"), "PLT0 edge: {edge}");
        }
    }
}

/// `--addr` selects which bodies are rendered, never whether the target policy
/// applies: a PE import slot named outright is still a labelled row, and the run
/// says on stderr that it exported no body for it.
#[test]
fn an_explicitly_named_import_slot_still_gets_no_body() {
    let (stdout, stderr) = run(&[&fixture("pe_imports.exe"), "--addr", "0x14000d1dc"]);
    for row in rows(&stdout, "functions") {
        assert_eq!(row.get("codeC"), Some(&Value::Null), "invented a body:\n{row}");
        assert_eq!(row.get("assembly"), Some(&Value::Null), "invented a listing:\n{row}");
    }
    assert!(
        stderr.contains("is not executable content"),
        "the dropped selection was silent: {stderr}"
    );
}

/// `codeC` names its language. `--language rust` reaches this command through
/// the shared parser, so it has to be refused here rather than answered with
/// Rust in a field called `codeC`.
#[test]
fn a_non_c_output_language_is_refused() {
    let (specs, binary) = (specs(), fixture("fauxware"));
    let spelling: [&[&str]; 2] =
        [&["--language", "rust"], &["--option", "setlanguage", "rust-language"]];
    for flag in spelling {
        let mut argv = vec!["decompile-graph", binary.as_str(), "--functions", "main"];
        argv.extend_from_slice(flag);
        argv.extend_from_slice(&["--sleighpath", specs.as_str()]);
        let output = Command::new(env!("CARGO_BIN_EXE_kuna"))
            .args(&argv)
            .output()
            .expect("spawn kuna decompile-graph");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{flag:?} was accepted: {stderr}");
        assert!(stderr.contains("C-only"), "{flag:?} failed for another reason: {stderr}");
    }
}

/// A rustc-built binary trips the auto-language policy on every other
/// whole-binary surface. It must not trip it here, or a Rust program's document
/// would carry Rust in `codeC` with no flag given at all.
#[test]
fn a_rust_binary_is_still_exported_as_c() {
    let stdout = graph(&[&fixture("rust_hello_x86_64")]);
    let bodies: Vec<String> = rows(&stdout, "functions")
        .into_iter()
        .filter_map(|r| r.get("codeC").and_then(Value::as_str).map(str::to_owned))
        .collect();
    assert!(!bodies.is_empty(), "the fixture rendered no bodies at all");
    for body in bodies {
        assert!(!body.starts_with("#[allow("), "Rust in codeC: {body}");
    }
}

/// The graph's `isEntryPoint` roots the document, and it was rooted at the raw
/// Mach-O `LC_MAIN` entryoff -- an address no row carries, so NO row was flagged
/// on any `LC_MAIN` image.
#[test]
fn a_macho_entry_point_row_is_flagged() {
    let document = graph(&[&fixture("macho_stripped_main")]);
    let flagged: Vec<String> = rows(&document, "functions")
        .into_iter()
        .filter(|row| row.get("isEntryPoint").and_then(Value::as_bool) == Some(true))
        .filter_map(|row| row.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    assert_eq!(flagged, vec!["main".to_string()], "exactly the LC_MAIN entry: {document}");
}

/// A copy of fixture `name` with its section header table erased, as firmware
/// ships many ELFs: everything kuna learns about it comes from the program
/// headers and `PT_DYNAMIC`.
fn sectionless(name: &str, test: &str) -> PathBuf {
    sectionless_patched(name, test, &[])
}

/// [`sectionless`], with `patches` of `(file offset, bytes)` applied.
fn sectionless_patched(name: &str, test: &str, patches: &[(usize, &[u8])]) -> PathBuf {
    let mut bytes = std::fs::read(fixture(name)).expect("read fixture");
    for (at, patch) in patches {
        bytes[*at..*at + patch.len()].copy_from_slice(patch);
    }
    let (shoff, shnum) = if bytes[4] == 2 { (0x28..0x30, 0x3a..0x40) } else { (0x20..0x24, 0x2e..0x34) };
    bytes[shoff].fill(0);
    bytes[shnum].fill(0);
    let path = std::env::temp_dir().join(format!("kuna-sectionless-{}-{test}-{name}", std::process::id()));
    std::fs::write(&path, bytes).expect("write section-less copy");
    path
}

fn graph_rows(path: &str) -> std::collections::BTreeMap<u64, Value> {
    rows(&graph(&[path, "--functions", "zz_none"]), "functions")
        .into_iter()
        .map(|row| (row["address"].as_u64().unwrap(), row))
        .collect()
}

/// Without section headers an import stub is known by what it does — load a
/// relocated import slot and jump through it — so every stub the sectioned image
/// calls a thunk is one in its section-less copy too, forwarding to an `import`
/// row for its slot. Covers the A32, Thumb, AArch64 (BTI/PAC, PAuth) and MIPS
/// (PLT and lazy `.MIPS.stubs`) linkers' entries.
#[test]
fn sectionless_import_stubs_are_thunks_through_their_slots() {
    for name in [
        "fmt_arm",
        "boundschecked_thumb.so",
        "plt_import_aarch64",
        "plt_import_x86_64",
        "dynseg_plt_x86_64",
        "i386_pie_nl",
        "plt_import_aarch64_bti_pac",
        "plt_import_aarch64_lld_pauth",
        "plt_mips32",
        "mipsstubs_noreturn_el.so",
        "mipsstubs_noreturn_eb.so",
    ] {
        let sectioned = graph_rows(&fixture(name));
        let copy = sectionless(name, "stubs");
        let document = graph(&[copy.to_str().unwrap(), "--functions", "zz_none"]);
        let _ = std::fs::remove_file(&copy);
        let edges = rows(&document, "edges");
        let stripped: std::collections::BTreeMap<u64, Value> = rows(&document, "functions")
            .into_iter()
            .map(|row| (row["address"].as_u64().unwrap(), row))
            .collect();
        let mut stubs = 0;
        for (address, row) in &sectioned {
            let Some(twin) = stripped.get(address) else { continue };
            if row["kind"] != "thunk" {
                continue;
            }
            stubs += 1;
            assert_eq!(twin["kind"], "thunk", "{name} @ {address:#x}: {twin}");
            assert_eq!(twin["name"], row["name"], "{name} @ {address:#x}");
            let slot = twin["forwardsTo"].as_u64().unwrap_or_else(|| panic!("{name} @ {address:#x}: {twin}"));
            let target = stripped.get(&slot).unwrap_or_else(|| panic!("{name}: no row for slot {slot:#x}"));
            assert_eq!(target["kind"], "import", "{name}: {target}");
            assert!(
                edges.iter().any(|e| e["callerAddress"].as_u64() == Some(*address)
                    && e["calleeAddress"].as_u64() == Some(slot)
                    && e["kind"] == "jump"),
                "{name}: no jump edge {address:#x} -> {slot:#x}"
            );
        }
        assert!(stubs > 0, "{name}: no stub survived in both documents");
    }
}

/// The exports of a section-less image are named from `PT_DYNAMIC`, at the even
/// entry of a Thumb function, in the inventory and in the graph alike.
#[test]
fn sectionless_exports_keep_their_names() {
    let copy = sectionless("boundschecked_thumb.so", "exports");
    let path = copy.to_str().unwrap().to_string();
    let stripped = graph_rows(&path);
    let output = Command::new(env!("CARGO_BIN_EXE_kuna"))
        .args(["functions", &path, "--json", "--sleighpath", &specs()])
        .output()
        .expect("spawn kuna functions");
    let _ = std::fs::remove_file(&copy);
    let inventory: Value = serde_json::from_slice(&output.stdout).expect("functions JSON");
    for (address, export) in [(0x1230u64, "clear_obj"), (0x124a, "dup_obj")] {
        assert_eq!(stripped[&address]["name"], export);
        assert_eq!(stripped[&address]["kind"], "normal");
        assert!(
            inventory["functions"].as_array().unwrap().iter().any(|f| f["address"] == address && f["name"] == export),
            "{export} missing from the inventory"
        );
    }
}

/// The probe only speaks for an image without section headers: a sectioned
/// image's `-fno-plt` tail jump through a local function's GOT slot keeps its
/// kind, and a stub-shaped function that first sets an argument is a wrapper.
#[test]
fn sectioned_images_and_wrappers_keep_their_kinds() {
    let sectioned = graph_rows(&fixture("gottailcall_x86_64.so"));
    for address in [0x1110u64, 0x1120] {
        assert_eq!(sectioned[&address]["kind"], "normal", "{}", sectioned[&address]);
    }
    // h's `add edi, 1` becomes `mov dil, 42`: every value known, but it sets a
    // parameter register, so h is still a wrapper (its slot is the import `ext`).
    let copy = sectionless_patched("gottailcall_x86_64.so", "wrappers", &[(0x1134, &[0x40, 0xb7, 0x2a])]);
    let stripped = graph_rows(copy.to_str().unwrap());
    let _ = std::fs::remove_file(&copy);
    // fwd3/tick jump through GLOB_DAT slots of functions the image defines; g/h
    // adjust an argument first. None of them is an import stub.
    for address in [0x1100u64, 0x1110, 0x1120, 0x1130] {
        if let Some(row) = stripped.get(&address) {
            assert_eq!(row["kind"], "normal", "{row}");
        }
    }
    // `mov al, 1` (a variadic call's vector count), a cache flush or fence, and `and rax, -3` before the
    // jump make a wrapper too; a bare `jmp [ext@GOT]` at h is a stub whose slot
    // row is named by its relocation, not by h.
    let cases: [(usize, &[u8], &str); 7] = [
        (0x1134, &[0xb0, 0x01, 0x90], "normal"),
        // `mov al, sil`: the caller's value as the vector count.
        (0x1134, &[0x40, 0x88, 0xf0], "normal"),
        // `clflush (%rax)` and `mfence` do work the p-code cannot show.
        (0x1134, &[0x0f, 0xae, 0x38], "normal"),
        (0x1134, &[0x0f, 0xae, 0xf0], "normal"),
        // `xor eax, eax; jmp *ext@GOT`: a variadic call's wrapper, still a jump
        // through `ext`'s slot.
        (0x1130, &[0x31, 0xc0, 0xff, 0x25, 0x80, 0x2e, 0x00, 0x00], "normal"),
        (0x1130, &[0x48, 0x8b, 0x05, 0x81, 0x2e, 0x00, 0x00, 0x48, 0x83, 0xe0, 0xfd, 0xff, 0xe0], "normal"),
        (0x1130, &[0xff, 0x25, 0x82, 0x2e, 0x00, 0x00], "thunk"),
    ];
    for (index, (at, patch, kind)) in cases.into_iter().enumerate() {
        let copy = sectionless_patched("gottailcall_x86_64.so", &format!("case{index}"), &[(at, patch)]);
        let rows = graph_rows(copy.to_str().unwrap());
        let _ = std::fs::remove_file(&copy);
        assert_eq!(rows[&0x1130]["kind"], kind, "case {index}: {}", rows[&0x1130]);
        // A rejected wrapper whose jump still reaches `ext`'s slot leaves that
        // slot the import `ext`.
        if index == 4 {
            assert_eq!(rows[&0x3fb8]["name"], "ext", "{}", rows[&0x3fb8]);
            assert_eq!(rows[&0x3fb8]["kind"], "import", "{}", rows[&0x3fb8]);
        }
        if kind == "thunk" {
            assert_eq!(rows[&0x1130]["forwardsTo"].as_u64(), Some(0x3fb8));
            assert_eq!(rows[&0x3fb8]["name"], "ext");
            assert_eq!(rows[&0x3fb8]["kind"], "import");
        }
    }
}

/// A MIPS lazy stub hands the resolver its caller's `$ra` in `$t7`; one that
/// moves anything else there, or nothing, is not the linker's stub.
#[test]
fn a_mips_lazy_stub_must_pass_the_return_address() {
    let copy = sectionless("mipsstubs_noreturn_el.so", "lazy");
    let clean = graph_rows(copy.to_str().unwrap());
    let _ = std::fs::remove_file(&copy);
    assert_eq!(clean[&0x550]["kind"], "thunk");
    assert_eq!(clean[&0x560]["kind"], "thunk");
    // memcpy's `move t7, ra` becomes `move t7, a0`; puts' becomes a `nop`.
    let copy = sectionless_patched(
        "mipsstubs_noreturn_el.so",
        "lazy-patched",
        &[(0x554, &[0x25, 0x78, 0x80, 0x00]), (0x564, &[0, 0, 0, 0])],
    );
    let rows = graph_rows(copy.to_str().unwrap());
    let _ = std::fs::remove_file(&copy);
    assert_eq!(rows[&0x550]["kind"], "normal", "{}", rows[&0x550]);
    assert_eq!(rows[&0x560]["kind"], "normal", "{}", rows[&0x560]);
}

/// A section-less image has no `$a` to end a Thumb run: the A32 export after a
/// Thumb one decodes as A32 because its even dynamic symbol says so.
#[test]
fn sectionless_a32_export_after_a_thumb_one_stays_a32() {
    let copy = sectionless("arm_mixed_isa_le32.so", "mixed");
    let document = graph(&[copy.to_str().unwrap(), "--functions", "bar"]);
    let _ = std::fs::remove_file(&copy);
    let bar = rows(&document, "functions").into_iter().find(|r| r["name"] == "bar").expect("bar row");
    let assembly = bar["assembly"].as_str().unwrap_or_default();
    assert!(assembly.lines().next().is_some_and(|l| l.contains("add r0,r0,#0x2")), "{assembly}");
}

/// The ELF entry point says its mode the way a symbol does: a hidden A32 entry
/// after a Thumb export, with no dynamic symbol of its own, decodes as A32.
#[test]
fn sectionless_a32_entry_point_after_a_thumb_export_stays_a32() {
    let copy = sectionless("arm_hidden_a32_entry_le32.so", "entry");
    let document = graph(&[copy.to_str().unwrap()]);
    let _ = std::fs::remove_file(&copy);
    let functions = rows(&document, "functions");
    let entry = functions.iter().find(|r| r["isEntryPoint"] == true).expect("entry row");
    let assembly = entry["assembly"].as_str().unwrap_or_default();
    assert!(assembly.lines().next().is_some_and(|l| l.contains("add r0,r0,#0x2")), "{assembly}");
    // No `forwardsTo` names an address that is not a row.
    let addresses: BTreeSet<u64> = functions.iter().filter_map(|r| r["address"].as_u64()).collect();
    for row in &functions {
        if let Some(target) = row["forwardsTo"].as_u64() {
            assert!(addresses.contains(&target), "{row}");
        }
    }
}

/// A Thumb export's mode ends with the export: the A32 PLT entry after it, which
/// no symbol covers, is still a stub through `ext`'s slot.
#[test]
fn sectionless_plt_after_a_thumb_export_stays_a32() {
    let copy = sectionless("arm_thumb_then_plt_le32.so", "thumb-plt");
    let rows = graph_rows(copy.to_str().unwrap());
    let _ = std::fs::remove_file(&copy);
    let stub = &rows[&0x168];
    assert_eq!(stub["kind"], "thunk", "{stub}");
    assert_eq!(stub["forwardsTo"].as_u64(), Some(0x200c), "{stub}");
    assert_eq!(rows[&0x200c]["name"], "ext");
}

/// An odd ELF entry point is Thumb for the walk, but its mode does not run on
/// into the A32 PLT entry after it.
#[test]
fn sectionless_plt_after_a_thumb_entry_point_stays_a32() {
    let copy = sectionless("arm_thumb_entry_then_plt_le32.so", "thumb-entry");
    let document = graph(&[copy.to_str().unwrap(), "--addr", "0x138"]);
    let _ = std::fs::remove_file(&copy);
    let by_address: std::collections::BTreeMap<u64, Value> =
        rows(&document, "functions").into_iter().map(|r| (r["address"].as_u64().unwrap(), r)).collect();
    let entry = by_address[&0x138]["assembly"].as_str().unwrap_or_default();
    assert!(entry.lines().next().is_some_and(|l| l.contains("adds r0,#0x1")), "{entry}");
    assert_eq!(by_address[&0x150]["kind"], "thunk", "{}", by_address[&0x150]);
    assert_eq!(by_address[&0x150]["forwardsTo"].as_u64(), Some(0x200c));

    // The PLT resolver before the entries (the lazy slots' initial value) is A32
    // too, whatever the entries' layout (`--long-plt`).
    for name in ["arm_thumb_entry_then_plt_le32.so", "arm_thumb_entry_then_longplt_le32.so"] {
        let copy = sectionless(name, "thumb-plt0");
        let document = graph(&[copy.to_str().unwrap(), "--define-function", "0x13c=plt0", "--addr", "0x13c"]);
        let _ = std::fs::remove_file(&copy);
        let plt0 = rows(&document, "functions").into_iter().find(|r| r["address"] == 0x13c).expect("plt0 row");
        let assembly = plt0["assembly"].as_str().unwrap_or_default();
        assert!(assembly.lines().next().is_some_and(|l| l.contains("str lr,[sp,#-0x4]!")), "{name}: {assembly}");
    }
}
