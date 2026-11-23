# bounds_checker

Static bounds/data-validation checker for Linux kernel C. Five-stage pipeline:

- **Stage 1** (`parsers/taint_scanner.py`, `parsers/cross_function.py`): per-function taint scanner + one-hop cross-function pass
- **Stage 1.5** (`stages/stage1_5_callers.py`): caller enumeration + request-builder static filter (`_REQUEST_BUILDER_CALLS`)
- **Stage 1.6** (`stages/stage1_6_classify.py`): one LLM call per unique source file — classifies role, injects implicit_bounds/protocol_context, auto-dismisses pure `request_encoder` files
- **Stage 1.7** (`smt/`): Z3 SMT refinement using bitvector arithmetic
- **Stage 2** (`stages/stage2_llm_analysis.py`): LLM adjudication per function (15 numbered prompt items + 2a–2f sub-checks)

Full category taxonomy, SMT properties, and Stage 2 prompt items: `bc_category_review_brief.md`

## Key design decisions

- **Bitvectors, not unbounded integers in SMT**: wraparound and truncation must be exact.
- **Retirement condition**: Stage 1.7 retires a finding only when the `safe` property matches what Stage 1's verdict rested on.
- **Cross-function pass is one hop only**: two hops raises FPs; Stage 1.5 looks UP from the callee to check caller-side guards.
- **Cat H excludes error-code variable names**: `_ERROR_CODE_VARS` = {rc, ret, err, error, retval, result, status, r, rv, retcode}.
- **NUL-term converters clear taint**: `_NUL_TERM_CONVERTERS` = {cifs_strndup_from_utf16, cifs_strndup_from_utf8}.
- **Cat I direct-receiver vs sub-handler**: `not-parameter` in caller_context means locally-cast (real bug); `not-static` or `all_callers_guarded` informs Stage 2 via prompt 2e.
- **Cat R / prop_underflow**: Cat R (Stage 1) detects `remaining -= tainted_len` in loops via `_find_underflow_guard`; `prop_underflow` (Stage 1.7) covers the outside-loop form where the wrapped value reaches a downstream sink; Stage 2 prompt item 14 covers both.
- **Wire-struct provenance**: `_SERVER_RESPONSE_STRUCTS` and `_WIRE_STRUCT_MIN_BYTES` loaded from `data/wire_structs/*.yaml`; dual-use types in `dual_use_sizes` contribute only to size table, not response table.
- **Output-parameter taint**: `_OUTPUT_TAINT_CALLS` dict maps function name → (arg_index, bit_width); covers `ceph_decode_*_safe` (arg 2, plain identifier) and `xdr_stream_decode_u*` (arg 1, address-of pointer).
- **Cat J**: scalar pointer parameters (`unsigned int *`, `u32 *`, etc.) identified from function signature once per function via `_scalar_ptr_params()`; fires when `*ptr = tainted_value`.
- **Cat K**: `_enclosing_loop()` walks parent chain; fires for `+= tainted_step` inside any loop without lower-bound guard. Unary `!` guards credited via `_has_unary_not_on()`.
- **Cat R**: `_find_underflow_guard(fn_body, minuend_var, subtrahend_var, ...)` checks for cross-variable comparisons, staleness (via `_fresh_writes`), and min-cap assignments (`subtrahend = min_t(T, minuend, ...)`). Fires for `-= tainted_len` and `remaining = remaining - tainted_len` (non-compound, via `_rhs_is_self_minus`) inside any loop on unsigned minuend types. Signed locals and signed function parameters (via `_build_param_signed`) are excluded.
- **L3**: Stage 1 detection deferred (cross-call formula comparison, no reuse by other categories); Stage 2 prompt items 15 and 2f cover it opportunistically.

## Scope

**In scope**: values tainted through scalar endian helpers (`le16_to_cpu` etc.) OR direct field reads from known server-response struct types (`_SERVER_RESPONSE_STRUCTS`), reaching memory, allocation, loop, shift, sign-conversion, or output-pointer sinks within one function or one call hop. Cat K (DoS/soft-lockup from zero-step loops) and Cat R (remaining-length underflow in loops) are in scope.

**Deliberately out of scope** (design boundaries, not temporary gaps):
- Dual-use struct types (`smb2_hdr`, `smb2_pdu`) — type alone does not establish provenance
- Purely local overflow — covered by `syntactic_lint`
- Cross-function UAF / refcount / double-fetch — requires whole-program alias analysis

## Deferred items

| Item | Prerequisite / blocker |
|---|---|
| ~~**Gap R (remaining-length loop)**~~ — **implemented as Category R** | Done |
| **G3 (per-field coverage)** — currently struct-level infoleak only | Field-definition parsing needed |
| **Category M** — `%s` over-read via printk/cifs_dbg | Format string parser |
| **L3 Option B** — Stage 1 structural formula extraction (alloc stride vs write stride) | No reuse by other categories; Stage 2 prompt items 15/2f cover it for now |
| **Bluetooth HCI dispatch handlers** — `hci_ev_*`, `hci_rp_*` receive pre-validated `void *data` via function-pointer dispatch; adding them risks FP flood | Stage 2 prompt item 13 (dispatcher pattern) needed first |

## Known guard gaps

- **Named-constant guards**: `_condition_has_named_size_guard` credits conservatively; `parsers/constant_resolver.py` resolves via `#include` chain (2 levels, `@lru_cache`). `scan_files(kernel_root=...)` passes this through; insufficient constants NOT credited.
- **Macro-wrapped guards**: `_has_sizeof_guard` (Cat I) and `_find_guards_between` (Cat B/C/E/F) both recognise `ceph_decode_need` via `_SIZEOF_GUARD_CALLS` / `_TAINT_GUARD_MACRO_SIZE_ARG`; add new macros there as needed.
- **Unary `!` guards**: `if (!len) break` now credited via `_has_unary_not_on()` as a lower-bound guard. Only for early-exit `if_statement`; `while (!done)` body is not credited (var == 0 there is not a useful forward-path bound).

## Active next steps

1. **Wider full-pipeline scan** — run all categories (A–M, R) on additional subsystems; `fs/nfs` and `net/bluetooth` already done; consider `net/wireless`, `drivers/net`, `fs/ceph`.
2. **Wider full-pipeline scan** — run all categories (A–R) on a broader set of subsystems (`fs/nfs`, `net/bluetooth`, `drivers/gpu/drm` with Cat I YAML expanded) to generate the next batch of Stage 2 findings.
3. **Wider full-pipeline scan** — run all categories (A–R) on a broader set of subsystems (`fs/nfs`, `net/bluetooth`, `drivers/gpu/drm` with Cat I YAML expanded) to generate the next batch of Stage 2 findings.

## Constraints

- Do NOT commit or push unless explicitly asked
- Git commits: `Co-Authored-By: Claude Sonnet 4.6 (1M context) <noreply@anthropic.com>`
- Update `bc_category_review_brief.md` whenever categories, SMT properties, or Stage 2 prompt items change
- Test suite: `python3 tests/run_all.py` — excludes Stage 2 (API cost); 84/84 Stage 1 tests currently
- Config: `bc_config.yaml` in project root; output: `bc_runs/`

## Recently completed

- **Category M** — `%s` over-read via format string: `_FORMAT_SINK_FNS` table (printk/cifs_dbg/seq_printf/dev_err/…), `_percent_s_arg_indices(fmt)` parser, `_extract_format_string(node)` extractor; fires when pointer-kind taint reaches a bare `%s` (no `.precision`); uses `_find_string_guard` for strnlen/memchr guard credit. 84/84 tests. SMB client: 1 finding (`is_valid_oplock_break` / `cifs_dbg(FYI, "%s", pnotify->FileName)`).
- **Cat R Stage 1.7 min-cap retirement** — `guard_kind='min-cap'` findings now retired directly at Stage 1.7: `_find_underflow_guard`'s second-pass proof is trusted without re-running the SMT (ITE truncation prevents Z3 from resolving the formula). `'min-cap': ('min-cap',)` added to `_BASIS_BY_KIND`; `SmtResult('safe', 'min-cap', ...)` returned immediately. Also added `min`/`min_t` ITE encoding to `encoder.py` (`_MIN_MACROS_2`/`_MIN_MACROS_3`) for general SMT benefit. 47/6 Stage 1.7 agree/disagree.
- **Cat R Stage 1.7 loop-clobber fix** — `protect_at_sink` parameter added to `_Walker` and `build_path`; for Cat R, the minuend variable is excluded from the sink-line clobber so its constrained value from guard processing remains readable by `prop_cat_r_underflow`. Cross-var guarded Cat R findings now correctly retired (`safe` → suppressed). 5 new Stage 1.7 EXPECT entries; 46 agree / 6 disagree (pre-existing Cat H failures).
- **Cat R non-compound form** — `_rhs_is_self_minus(rhs, lhs_var, source)` detects `remaining = remaining - len`; inline min-cap on the right operand suppressed via `_nc_rhs_min`; 79/79 tests.
- **Cat R signed-parameter gap fixed** — `_build_param_signed(fn_body, source)` added; navigates to `fn_body.parent` function definition, collects plain scalar `parameter_declaration` nodes whose type is in `_SIGNED_TYPES` (identifier declarator only, not pointer); merged into `signed_vars` at scan time; 76/76 tests. Added `ssize_t`/`loff_t` typedefs to probe stubs.
- **Cat R min-cap guard** — `_find_underflow_guard` second pass detects `subtrahend = min_t(T, minuend, ...)` (assignment or init_declarator, `line_lo <= stmt_line`); Pattern 2 inline min (`remaining -= min(remaining, len)`) suppressed at Cat R detection via `_r_rhs_min` check; 75/75 tests. Eliminated both FPs from sunrpc/wireless scan (`gss_read_proxy_verf`, `cfg80211_get_p2p_attr`).
- **Cat R staleness fix** — `_find_underflow_guard` now checks `_fresh_writes` for both `minuend_var` and `subtrahend_var` between the guard statement and the subtraction; stale guards (e.g. `remaining = new_value` after `if (len > remaining)`) are no longer credited; 73/73 tests.
- **Unary `!` guard recognition** — `_has_unary_not_on()` added; `if (!len) break` now credited as a lower-bound guard by `_find_guards_between`; prevents zero-step Cat K FPs and similar; 72/72 tests.
- **Category R** — remaining-length underflow in loops: `remaining -= tainted_len` without cross-variable guard (`_find_underflow_guard`); detects 4 guard forms (early exit subtrahend-left/right, body-enclose subtrahend-left/right).
- **Category K** — `_enclosing_loop()` helper; fires for tainted `+=` inside loop without lower-bound guard (soft-lockup DoS).
- **Category J** — scalar output-pointer assignment detector; `_scalar_ptr_params()` from function signature; `*nbytes = tainted_value` pattern; 6 findings in smb2pdu.c.
- **L3 Stage 2 coverage** — prompt items 15 and 2f ask LLM to check alloc/write formula mismatch opportunistically.
- **Category I multi-cast/Gap P** — confirmed already done in alias Step 5; stale deferred entry removed.
- **Output-parameter taint** — `_OUTPUT_TAINT_CALLS`: `ceph_decode_*_safe` (arg 2 plain id), `xdr_stream_decode_u*` (arg 1 address-of); mds_client.c 10→21 findings.
- **`_find_guards_between` macro guards** — `_TAINT_GUARD_MACRO_SIZE_ARG`: `ceph_decode_need` now credits upper bound on its size argument for Cat B/C/E/F.
- **Named-constant resolver** — `parsers/constant_resolver.py`; follows `#include` 2 levels; resolves integer literals, arithmetic, macro refs, `sizeof(T)` via `_WIRE_STRUCT_MIN_BYTES`; `scan_files(kernel_root=...)` wired.
- **Stage 2 prompt item 15 + 2f** — L3 formula mismatch; also renumbered: item 14 = unsigned subtraction underflow (was 14), item 15 = L3 (new).
- **Taint source expansion** — `be32_to_cpup`/`le32_to_cpup` (NFS), `__le*_to_cpu`/`__be*_to_cpu` (Bluetooth), `je16/32_to_cpu` (JFFS2), `fs16/32/64_to_cpu` (BeFS), `ceph_decode_8/16/32/64` (Ceph).
- **Stage 1.6 file classification**, **Stage 2 request-builder pre-filter**, **`--categories all`**, **report directory consolidation**, **`--progress` timing**, **Bluetooth HCI YAML**, **named-constant guard (Cat I Path 1b)** — all done; details in git log.
