# bounds_checker

Static bounds/data-validation checker for Linux kernel C. Four-stage pipeline:

- **Stage 1** (`parsers/taint_scanner.py`, `parsers/cross_function.py`): per-function taint scanner + one-hop cross-function pass
- **Stage 1.5** (`stages/stage1_5_callers.py`): caller enumeration + request-builder static filter (`_REQUEST_BUILDER_CALLS`)
- **Stage 1.6** (`stages/stage1_6_classify.py`): one LLM call per unique source file — classifies role (decoder/encoder/mixed), injects implicit_bounds and protocol_context into Stage 2 prompts; auto-dismisses pure `request_encoder` files
- **Stage 1.7** (`smt/`): Z3 SMT refinement using bitvector arithmetic
- **Stage 2** (`stages/stage2_llm_analysis.py`): LLM adjudication per function (15 numbered prompt items + 2a–2e sub-checks)

Full category taxonomy, SMT properties, and Stage 2 prompt items: `bc_category_review_brief.md`

## Key design decisions

- **Bitvectors, not unbounded integers in SMT**: wraparound and truncation must be exact.
- **Retirement condition**: Stage 1.7 retires a finding only when the `safe` property matches what Stage 1's verdict rested on.
- **Cross-function pass is one hop only**: two hops raises FPs; Stage 1.5 looks UP from the callee to check caller-side guards.
- **Cat H excludes error-code variable names**: `_ERROR_CODE_VARS` = {rc, ret, err, error, retval, result, status, r, rv, retcode}.
- **NUL-term converters clear taint**: `_NUL_TERM_CONVERTERS` = {cifs_strndup_from_utf16, cifs_strndup_from_utf8}.
- **Cat I direct-receiver vs sub-handler**: `not-parameter` in caller_context means locally-cast (real bug); `not-static` or `all_callers_guarded` in caller_context informs Stage 2 via prompt 2e.
- **Gap R/S (prop_underflow)**: Stage 1.7 misleadingly returns `safe` for unsigned subtraction underflow; Stage 2 prompt item 15 covers the reasoning gap.
- **Wire-struct provenance**: `_SERVER_RESPONSE_STRUCTS` and `_WIRE_STRUCT_MIN_BYTES` loaded from `data/wire_structs/*.yaml`; dual-use types in `dual_use_sizes` contribute only to size table, not response table.

## Scope

**In scope**: values tainted through scalar endian helpers (`le16_to_cpu` etc.) OR direct field reads from known server-response struct types (`_SERVER_RESPONSE_STRUCTS`), reaching memory, allocation, loop, shift, or sign-conversion sinks within one function or one call hop.

**Deliberately out of scope** (design boundaries, not temporary gaps):
- Dual-use struct types (`smb2_hdr`, `smb2_pdu`) — type alone does not establish provenance
- Purely local overflow — covered by `syntactic_lint`
- Cross-function UAF / refcount / double-fetch — requires whole-program alias analysis
- DoS findings (zero-length TLV / infinite loop) — pending scope decision before Cat K

## Deferred items

| Item | Prerequisite / blocker |
|---|---|
| **Gap R (remaining-length loop)** — `prop_underflow` covers Pattern 2 only; loop-body subtraction not visible at post-loop sink | Path encoder limitation |
| **G3 (per-field coverage)** — currently struct-level infoleak only | Field-definition parsing needed |
| **Category I (multi-cast / Gap P)** — different-type alias of same buffer | **Done** — implemented in alias Step 5 (`guarded_I_cross_type_larger_guard` / `bug_I_cross_type_smaller_guard` tests pass). CLAUDE.md deferred entry was stale. |
| **Category J** — server-supplied count → scalar output pointer parameter | **Done** — fires when `*scalar_param = tainted_value` for parameters identified as `unsigned int *`, `u32 *`, etc. from the function signature. Guard check via `_find_guards_between`. 63/63 tests. |
| **Category K** — zero-length TLV / infinite loop (DoS) | **Done** — fires when tainted `+=` step is inside a loop without lower-bound guard. `_enclosing_loop()` helper. 65/65 tests. |
| **Category M** — `%s` over-read via printk/cifs_dbg | Format string parser |
| **L3** — allocation-formula vs write-formula mismatch | Stage 1 detection deferred (requires cross-call formula comparison — Option B on back-burner); Stage 2 prompt items 15 and 2f ask the LLM to check the pattern opportunistically. |

## Known guard gaps (not yet implemented)

- **`_find_guards_between` (Cat B/C/E taint values)**: now supports `while_statement` and `for_statement` as guards when the sink is inside the loop body; `do_statement` excluded (condition runs after body).
- **Named-constant guards**: `if (skb->len < VENDOR_CAPA_BASE_SIZE)` — `_condition_has_named_size_guard` credits conservatively; `parsers/constant_resolver.py` resolves the constant's value by following `#include` chains (up to 2 levels, `@lru_cache`). When `kernel_root` is passed to `scan_files`, Path 1b in `_has_sizeof_guard` verifies the constant is `>= struct_min_bytes`; insufficient constants are NOT credited. Unresolvable constants fall back to conservative credit.
- **Macro-wrapped guards in taint path**: both `_has_sizeof_guard` (Cat I) and `_find_guards_between` (Cat B/C/E/F) now recognise `ceph_decode_need` via `_TAINT_GUARD_MACRO_SIZE_ARG`; add new macros there as needed.

## Active next steps

1. ~~**`_find_guards_between` while/for extension**~~ — **done**; 58/58 tests.
2. **Named-constant guard recognition** — prerequisite for Bluetooth HCI YAML activation; options: (a) constant propagation from `preproc_def` nodes, (b) heuristic `if (len_var < CONSTANT)` credited conservatively.
3. ~~**Bluetooth HCI YAML**~~ — **done**; `data/wire_structs/bluetooth_hci.yaml` added. Covers direct-receiver structs in `hci_codec.c` and `hci_event_hdr`. Dispatch-table sub-handler structs (`hci_ev_*`, `hci_rp_*`) intentionally excluded to avoid FP flooding — those are pre-validated by `hci_cc_func`.
4. **Wider G3 scan** — G3 finds 0 in fs/smb; try `--categories G3` on drivers/gpu/drm or net/.
5. ~~**Timing output**~~ — **done**. Per-stage `→ Stage N done in M:SS` always printed. `--progress` / `-p` flag enables a live `MM:SS elapsed...` counter on stderr (background thread, `\r` in-place update, only when stderr is a TTY).

## Constraints

- Do NOT commit or push unless explicitly asked
- Git commits: `Co-Authored-By: Claude Sonnet 4.6 (1M context) <noreply@anthropic.com>`
- Update `bc_category_review_brief.md` whenever categories, SMT properties, or Stage 2 prompt items change
- Test suite: `python3 tests/run_all.py` — excludes Stage 2 (API cost); 65/65 Stage 1 tests currently
- Config: `bc_config.yaml` in project root; output: `bc_runs/`

## Recently completed

- **Stage 1.6 file classification** — `stages/stage1_6_classify.py`; one LLM call per unique source file; injects `implicit_bounds`/`protocol_context` into Stage 2 prompts; auto-dismisses pure request-encoder files. Uses `llm.classify_model` (falls back to `llm.model`).
- **Stage 2 request-builder pre-filter** — `_REQUEST_BUILDER_CALLS` frozenset in Stage 1.5; `_fn_calls_request_builder()` tags each finding's function; Stage 2 `_work()` auto-dismisses without LLM call. 23/122 functions in smb2pdu.c caught.
- **Stage 2 file-context injection** — `file_context_section` added to `_PROMPT_TEMPLATE`; file role, implicit bounds, protocol context prepended to each Stage 2 prompt.
- **Taint source expansion** — added: `be32_to_cpup`/`le32_to_cpup` family (NFS XDR, 102 uses in nfs4xdr.c); `__le*_to_cpu`/`__be*_to_cpu` double-underscore variants (Bluetooth); `je16_to_cpu`/`je32_to_cpu` (JFFS2); `fs16/32/64_to_cpu` (BeFS); `ceph_decode_8/16/32/64` (Ceph).
- **Taint-source survey tool** — `tools/survey_taint_sources.py`; scans any path for call-return patterns not in TAINT_SOURCES; ranked by frequency.
- **`--categories all`** — `parse_categories('all')` expands to every valid category; case-insensitive.
- **Report directory consolidation** — sort key changed to `(dir, filepath, fn_name)`; each directory section now appears exactly once.
- **`_find_guards_between` while/for** — `while_statement`/`for_statement` conditions now guard sinks inside the loop body (Cat B/C/E/F); do-while excluded; 3 new test cases; 58/58.
- **Cat I caller enumeration (Stage 1.5)** — `annotate_cat_i_findings()`: static functions with parameter-based Cat I findings get caller_context with sizeof-guard check at each call site; `not-parameter` labels direct receivers; 1 finding auto-dismissed in fs/smb/client (`cifs_fill_dirent_posix`).
- **Macro guard recognition** — `_SIZEOF_GUARD_CALLS` + second walk in `_has_sizeof_guard` for standalone macro calls (`ceph_decode_need`); Ceph types enabled in `ceph.yaml`; 55/55 tests.
- **Stage 2 Cat I prompt items 13 + 2e** — dispatch-layer vs. direct-receiver reasoning; typed-pointer parameter → FP; raw-buffer internal cast → real bug.
- **Wire-struct data files** — `data/wire_structs/*.yaml`; `smb2.yaml` (verified sizes), `ceph.yaml` (enabled, `ceph_decode_need` guards now recognised); `_load_wire_struct_tables()` loader.
- **while/for guard extension** — `_has_sizeof_guard` now checks `while_statement` and `for_statement` conditions; do-while excluded.
- **Alias analysis Steps 1–6** — provenance table, provenance taint, Cat I single-cast, alias roots, cross-type size guards, G3 scanner; all complete. Tree-wide Cat I scan: 133 findings (all in fs/smb/). Stage 2 LLM on fs/smb: 57 real bugs (OOB reads in SMBv2 command handlers), 76 FPs (request builders + sub-handlers).
- **`--categories` filtering** — `scan_files` category filter applied; each category only shows in summary when requested.
- **Ceph Cat I + macro guard** — `ceph_decode_need` now recognized; fs/ceph: 2 Cat I findings, both FPs (handle_reply has sizeof guard, mds_alloc_msg is sub-handler); net/ceph messenger not yet run through Stage 2.
