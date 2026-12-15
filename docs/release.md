# Versioning & binary releases

How kuna versions itself and how the binary release CI
(`.github/workflows/release.yml`) turns a day's work on `main` into a tagged
GitHub Release.

## The version scheme: MAJOR.MINOR

kuna versions are **two components only** — `MAJOR.MINOR` (e.g. `0.14`,
`1.3`). There is no patch component.

| Component | Where it lives | Who/what changes it |
|---|---|---|
| **MAJOR** | The top-level `VERSION` file (a single integer). | A maintainer, by editing the file in a PR. `.github/CODEOWNERS` routes any `VERSION` change to maintainer review (enforced once branch protection on `main` requires code-owner review). |
| **MINOR** | Not stored — **derived** from the release tags: a commit tagged `vMAJOR.N` is `MAJOR.N`; any other commit is one past the highest `vMAJOR.*` tag. | Each release, automatically. No bot commits, no push-backs: the release's own tag *is* the bump. |

Consequences worth knowing:

- **Each release bumps the minor by exactly 1**, however many commits it
  batches — a night that merged eight PRs still goes `v1.979` → `v1.980`.
  (Until 2026-10 the minor was the commit count since `VERSION` changed, which
  jumped it by a whole day's merges; `v1.978` is the last release cut that way,
  and the count continues from it.)
- The first release after a `VERSION` edit is `MAJOR.0` — bumping the major
  resets the minor.
- An untagged commit reports the version the *next* release would take, so
  between releases every commit on `main` shares one number; a dev build is
  identified by its commit hash, not its version.

Compute it locally:

```bash
make version          # or: bash scripts/version.sh
```

The script needs the release tags (the minor is read from them) and errors out
on shallow clones; in a clone without the tags it reports the wrong minor, so
`git fetch --tags` first.

## What `kuna --version` reports

Release CI exports `KUNA_VERSION=<MAJOR.MINOR>` while building; `kuna-cli`
bakes it in via `option_env!` and `kuna --version` prints exactly that (Cargo's
own package version must stay three-part semver, so it is not used for
releases). Dev builds without the env var fall back to the workspace Cargo
version.

## The release workflow

### When it runs

**One release a night, batching the day's merges** — not one per push. Three
triggers:

| Trigger | When | Why |
|---|---|---|
| `schedule` | 06:00 UTC daily (~02:00 America/New_York) | The normal path. Whatever landed that day ships together. |
| `push` to `main`, `paths: [VERSION]` | A MAJOR bump lands | A major is an intentional milestone; it should not wait for the night. |
| `workflow_dispatch` | On demand, Actions tab | Cut a release now, or re-run a failed one. With the `dry_run` input, build and check everything and publish nothing. |

There is deliberately **no "has anything changed?" guard**, because the version
scheme already is one: a commit that already carries a release tag reports that
tag's version, so a nightly run on an unchanged `main` recomputes the same
`MAJOR.MINOR`, the `version` job finds that tag already published, and every
downstream job skips. A quiet day costs one
~30-second job and publishes nothing.

Before this, every push to `main` released: one busy day produced **18 releases
and 18 tags**.

A change to the workflow itself is tried before it merges with a dry run from
its branch: every job but **release** runs, the archive is left as a
workflow artifact, and no tag or release is created.

```bash
gh workflow run release.yml --ref <branch> -f dry_run=true
```

### The jobs

1. **version** — computes `MAJOR.MINOR` from a full checkout (history and
   tags) and skips the whole run if tag `vMAJOR.MINOR` already exists (the
   no-op guard above). A failed run creates no tag — the tag is the last thing
   published — so re-running it recomputes the same version.
2. **specs** — compiles every `.slaspec` → `.sla` once on Linux and packages
   the whole `specs/` tree as `kuna-v<ver>-specs.tar.gz`. `.sla` files are
   platform-independent, so one tree serves every OS: each **build** row
   embeds it, and it also ships as an asset (for `KUNA_SPECS`, and the
   nightly's speed baseline).
3. **build** (after **specs**) — lays the compiled tree over the checkout's
   `specs/`, then `cargo build --release -p kuna-cli --features embed-specs`
   for Linux `x86_64-unknown-linux-gnu` only (the DeepBits fork builds just
   the platform DrBinary deploys; upstream also builds musl, arm64, macOS,
   Windows and a KunaDecompiler Ghidra extension zip). The archive
   (`kuna-v<ver>-linux-x86_64.tar.gz`) contains `kuna`, `LICENSE`, `NOTICE` —
   `kuna` is self-contained: the decompiler console (`decomp_dbg`) and the
   SLEIGH compiler (`slacomp`) are built in as hidden subcommands, and
   `embed-specs` carries the compiled SLEIGH tree. Two smoke tests assert
   `kuna --version` prints the release version and that `kuna`, copied alone
   into an empty directory with no spec override, decompiles a fixture.
4. **release** — `gh release create v<ver>` with all assets, tagging the built
   commit. This is what creates the git tag; no tags are pushed from anywhere
   else.

## Using a released binary

`kuna` is the only file a release needs. It runs its own decompiler console
and SLEIGH compiler, and carries the compiled SLEIGH tree, which it unpacks
once — on first use, under a name derived from the tree's contents — into the
per-user cache directory (`%LOCALAPPDATA%\kuna` on Windows,
`~/Library/Caches/kuna` on macOS, `$XDG_CACHE_HOME/kuna` or `~/.cache/kuna`
elsewhere, and the system temp directory when none of those is writable):

```bash
tar xzf kuna-v<ver>-linux-x86_64.tar.gz
./kuna-v<ver>-linux-x86_64/kuna decompile ./a.out main
```

`KUNA_SPECS` still overrides the built-in tree (for example with the
`kuna-v<ver>-specs.tar.gz` asset, or a tree of your own); the full list of
overrides is in `docs/cli.md`. A release whose specs did not change reuses
the tree already unpacked. Old trees are never removed automatically; deleting
the cache directory is always safe, and the next run unpacks again.

(Inside a repo checkout none of this applies — a plain `cargo build` carries no
specs, and they are found from the repo root. `make specs` then
`cargo build --release -p kuna-cli --features embed-specs` builds the
self-contained binary locally.)

The `kuna-v<ver>-KunaDecompiler-ghidra_<ghidra-version>.zip` asset is not an
archive to extract — install it from inside Ghidra (**File → Install
Extensions… → `+`**); see `integrations/ghidra/KunaDecompiler/README.md`.
