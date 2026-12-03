# pqready

Finds Solana on-chain programs that depend on elliptic-curve and other quantum-vulnerable public-key cryptography (curve syscalls, RSA-style modular exponentiation and signature precompiles).

## Usage

```sh
cargo build --release

# 1. Pull program metadata and ELFs from your node (resumable: existing ELFs are skipped)
./target/release/pqready fetch --rpc http://127.0.0.1:8899 --out data/raw
#    metadata only, fast first pass:
./target/release/pqready fetch --rpc http://127.0.0.1:8899 --out data/raw --skip-elfs

# 2. Scan
./target/release/pqready scan --raw data/raw --out data/scans/$(date +%F)

# Validate on a single binary
./target/release/pqready scan-one data/raw/elf/<program-id>.so
```

Node requirement: `--account-index program-id`, otherwise `getProgramAccounts` on the loaders scans the whole accounts DB and may time out.

## Outputs

- `data/raw/programs.csv`: program ID, loader, ProgramData address, deploy slot, `upgradeable`, upgrade authority, status (deployed/closed/retracted/finalized), ELF length and SHA-256, fetch slot.
- `data/raw/elf/<program-id>.so`: the ELFs.
- `scans/<date>/dependencies.csv`: one row per program & dependency: kind (`syscall` / `precompile_ref`), name, class, evidence, count, r1 hints.
- `scans/<date>/scan_summary.csv`: one row per program: parse status, counts, unresolved static-call hashes, unknown imports.

## How detection works

- **Call sites**: code is decoded into instructions and a control-flow graph per function (`sbpf.rs`). Syscall calls are identified by relocation (legacy: `R_BPF_64_32` against an undefined symbol) or by static-syscall hash (`call` with src = 0, imm = murmur3_32(name)). Unknown hash-like immediates are reported, not dropped.
- **Selectors** (`constprop.rs`): for `sol_curve_*` (curve id) and `sol_alt_bn128_*` (operation), the set of constant values r1 can hold on every path into the call, by constant propagation within functions and across direct calls (so selectors passed through non-inlined wrappers are traced to their callers). A site where any path gives a non-constant value counts as `unknown_selector_sites`. Values are never guessed.
- **Reachability**: roots are the entry point, exported functions and functions whose address is taken (relocations, `lddw` constants). Syscall sites not reachable from a root through direct calls count as `unreachable_sites` (possible dead code). `indirect_calls` (`callx`) marks programs where missed address-taken functions could make selector sets incomplete.
- **Precompile references**: the 32-byte program IDs of the Ed25519, secp256k1 and secp256r1 precompiles, the ZK ElGamal proof program and the Instructions sysvar, found in the ELF bytes. A candidate signal, neither necessary nor sufficient for a dependency: establish it by source review or differential simulation.

## Notes

```mermaid
sequenceDiagram
    participant O as Operator
    participant P as pqready
    participant R as RPC node
    participant D as Disk
    O->>P: fetch --rpc --out
    P->>R: getSlot (finalized)
    P->>R: getProgramAccounts
    P->>R: getMultipleAccounts
    P->>D: ELFs, programs.csv
    O->>P: scan --raw --out
    D->>P: programs.csv, ELFs
    P->>P: scan_elf per ELF
    P->>D: dependencies.csv, scan_summary.csv
    P-->>O: N scanned, M flagged
```

## Flow

`fetch` snapshots every program ELF over RPC; `scan` statically classifies each ELF into CSV rows.

- Fetch: finalized slot; 5 `getProgramAccounts` across 4 loaders; upgradeable ELFs by `getMultipleAccounts`, ≤100 per batch; existing ELFs skipped `[read src/fetch.rs:245-264,310-327,353-382]`.
- Scan input: programs with a local ELF, analysed in parallel (rayon) `[read src/main.rs:296-319]`.
- `scan_elf`: relocations and imports → SBPF decode → call classification → constant propagation → precompile-ID verdicts → PQ table search `[read src/elf.rs:166-209,296-317,341-368,406-433]`.
- Output: `dependencies.csv` (program × dependency, benign syscalls omitted) and `scan_summary.csv` (per program; parse errors recorded, run continues) `[read src/main.rs:321-334,426-432,451-453]`.
- Flagged = at least one quantum-vulnerable syscall or precompile reference `[read src/main.rs:325-327]`.

## Verify before trusting counts

- Cross-reference the syscall name list in `src/syscalls.rs` against Agave's registry for the scanned release. Missing names surface as `unknown_imports` or unresolved hashes, not as silent misses.
- Double-check account layouts in `src/fetch.rs` (upgradeable ProgramData header = 45 bytes; loader-v4 header = 48 bytes, status codes).
- Confirm curve-id and alt_bn128 operation constants, to interpret r1 hints.
- Verify static-syscall encoding for the SBPF versions in use (`e_flags` is recorded).
- Check for known positives: a ZK Compression program (alt_bn128), a bridge core (secp256k1), a passkey wallet (secp256r1), Token-2022 (ZK ElGamal ref).

## Tested so far

Unit tests: murmur3 reference vectors, known syscall hashes, ProgramData header parsing, precompile matching, and the analysis (straight-line constants, branch merges, values from memory, calls clobbering r1-r5, selectors through wrappers, exported wrappers, unreachable sites, `lddw` slot counting, unknown hashes, `callx`). End-to-end on clang-compiled BPF objects: selectors through a non-inlined wrapper ({0, 1}), a branch-chosen BN254 operation ({2, 3}), an exported wrapper (unknown), and a kept-but-uncalled function (unreachable).

## Terms

| Term | Definition | Source |
|---|---|---|
| Operator | Person or script invoking the CLI. | `[inferred]` |
| RPC node | Solana node exposing JSON-RPC over HTTP. | `[inferred]` |
| Disk | Local directories holding fetched data and scan outputs. | `[inferred]` |
| `fetch` | Subcommand downloading program metadata and ELFs from an RPC node. | `src/main.rs:41-53` |
| `--rpc` | RPC URL; default `http://127.0.0.1:8899`. | `src/main.rs:43-44` |
| `--out` | Output directory of `fetch` or `scan`. | `src/main.rs:45-46,58-59` |
| ELF | Executable and Linkable Format; binary container of a deployed Solana program. | `[inferred]` |
| Finalized slot | Latest slot the cluster finalized; stored as `fetched_slot` in every row. | `src/fetch.rs:245-248,287` |
| `getSlot` | JSON-RPC method returning the current slot at a given commitment. | `[inferred]` |
| `getProgramAccounts` | JSON-RPC method returning all accounts owned by a program; here, by each loader. | `src/fetch.rs:132-162` |
| `getMultipleAccounts` | JSON-RPC method returning data for a list of addresses. | `src/fetch.rs:164-182` |
| Loader | On-chain program owning executable accounts; four tracked: v1, v2, upgradeable, v4. | `src/fetch.rs:28-31` |
| Upgradeable ELF | ELF of an upgradeable-loader program, stored in a separate account after a 45-byte header. | `src/fetch.rs:34,330-335` |
| `programs.csv` | `fetch` output; one row per program: loader, authority, status, ELF length and hash. | `src/fetch.rs:37-52,423-428` |
| `scan` | Subcommand analysing downloaded ELFs and writing dependency tables. | `src/main.rs:54-60` |
| `--raw` | `scan` input directory, as written by `fetch`. | `src/main.rs:56-57` |
| rayon | Rust data-parallelism library; parallel iterators over a thread pool. | `[inferred]` |
| `scan_elf` | Function turning one ELF's bytes into a report of crypto dependencies. | `src/elf.rs:75-117` |
| Relocation | ELF record marking a location to patch; here it names the syscall or function a call targets. | `src/elf.rs:176-196` |
| Import | Undefined dynamic symbol: a syscall the program links against. | `src/elf.rs:258-272` |
| Syscall | Runtime-provided function called from program bytecode. | `[inferred]` |
| SBPF | Solana's eBPF-derived bytecode; 8-byte instruction slots. | `src/sbpf.rs:4` |
| SBPF decode | Conversion of executable bytes into instruction records. | `src/sbpf.rs:61-96` |
| Call classification | Labelling each call as syscall, internal, indirect, unresolved or unknown. | `src/sbpf.rs:131-189` |
| Constant propagation | Static analysis tracking which constants each register can hold per instruction. | `src/constprop.rs:41-94` |
| Precompile | Native program verifying signatures in a transaction; tracked: Ed25519, secp256k1, secp256r1. | `src/precompile.rs:26-41` |
| Precompile-ID verdict | Rule assigned to a precompile ID found in the ELF: `key_list`, `id_compared`, `id_passed`, `referenced`, `bytes_unreferenced`. | `src/precompile.rs:160-180` |
| PQ table | Constant NTT table of ML-DSA, ML-KEM or Falcon, matched in the program's loaded data. | `src/pqtables.rs:123-151` |
| `dependencies.csv` | `scan` output; one row per program and non-benign dependency: kind, name, class, evidence, counts. | `src/main.rs:105-119,451-453` |
| `scan_summary.csv` | `scan` output; one row per program: parse status, ELF flags, vulnerable counts, unknown imports. | `src/main.rs:121-137` |
| Benign syscall | Syscall classed as irrelevant to post-quantum risk, e.g. logging, hashing, memory. | `src/syscalls.rs:20-21,68-101` |
| Quantum-vulnerable | Class for elliptic-curve syscalls (secp256k1, curve, alt_bn128) and qualifying precompile references. | `src/syscalls.rs:54-65`; `src/main.rs:477-480` |
| Flagged | Program with at least one quantum-vulnerable syscall or precompile reference. | `src/main.rs:325-327` |
| Parse error | ELF read or parse failure, stored in the summary row's `error` field. | `src/main.rs:426-432,493` |
