//! `kuna decompile --raw-mnemonics`: the `--raw` listing, line for line, with
//! each operator upstream draws as a symbol spelled as its p-code mnemonic, so
//! a signed and an unsigned comparison (both `<=` in `--raw`) read apart.
use crate::common;
use std::process::Command;

fn run(args: &[&str]) -> (String, String, bool) {
    let bin = std::env::var_os("KUNA_TEST_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_kuna").into());
    let output = Command::new(bin).args(args).output().expect("spawn kuna");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.success(),
    )
}

#[test]
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn operators_are_spelled_as_mnemonics_and_nothing_else_changes() {
    let fixture = common::fixture("passthrough_bodyreads_x86_64");
    let (raw, stderr, ok) = run(&["decompile", &fixture, "mix", "--raw"]);
    assert!(ok, "--raw:\n{stderr}");
    let (named, stderr, ok) = run(&["decompile", &fixture, "mix", "--raw-mnemonics"]);
    assert!(ok, "--raw-mnemonics:\n{stderr}");
    let (raw, named): (Vec<_>, Vec<_>) = (raw.lines().collect(), named.lines().collect());
    assert_eq!(raw.len(), named.len(), "one line per line");
    let mut renamed = 0;
    for (r, n) in raw.iter().zip(&named) {
        if r == n {
            continue;
        }
        renamed += 1;
        // `out = in0 <= in1` becomes `out = INT_SLESSEQUAL(in0,in1)` (or INT_LESSEQUAL ...).
        let (lhs, rhs) = n.split_once(" = ").expect("an operator line has an output");
        assert!(r.starts_with(lhs), "only the operator changes:\n{r}\n{n}");
        let name = rhs.split('(').next().unwrap();
        assert!(
            !name.is_empty() && name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'),
            "a mnemonic: {n}"
        );
    }
    assert!(renamed > 0, "the fixture has operators:\n{}", raw.join("\n"));
    // The p-code lines (`<seqnum>:\t...`), less branches, whose `!= 0)` is not an operator.
    let ops: Vec<_> = named.iter().filter(|l| l.contains(":\t") && !l.contains("\tgoto ")).collect();
    for symbol in [" <= ", " < ", " == ", " != ", " + ", " - ", " & "] {
        assert!(!ops.iter().any(|l| l.contains(symbol)), "{symbol:?} left in:\n{}", named.join("\n"));
    }
}

#[test]
fn it_is_refused_with_json_like_raw() {
    let fixture = common::fixture("passthrough_bodyreads_x86_64");
    let (_, stderr, ok) = run(&["decompile", &fixture, "mix", "--raw-mnemonics", "--json"]);
    assert!(!ok && stderr.contains("--raw is not supported with --json"), "{stderr}");
}
