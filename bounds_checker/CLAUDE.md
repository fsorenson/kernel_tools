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
- **Cat R / prop_underflow**: Cat R (Stage 1) detects loop-body underflow; `prop_underflow` (Stage 1.7) covers outside-loop form; `prop_cat_r_underflow` added for direct `UGT(subtrahend, minuend)` check with `protect_at_sink` to prevent loop-clobber losing the constrained minuend; Stage 2 prompt item 14 covers both.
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
| **G3 (per-field coverage)** — currently struct-level infoleak only; would narrow FPs but adds few TPs | Field-definition parsing; low priority |
| **L3 Option B** — Stage 1 alloc-formula vs. write-formula mismatch (the NFSD CVE-2026-99362 class) | Multi-function taint tracking; architectural change; Stage 2 prompt items 15/2f cover it opportunistically |
| **Bluetooth HCI dispatch handlers** — `hci_ev_*`, `hci_rp_*` receive pre-validated data; Stage 2 prompt item 16 (2g) now covers this; re-scan to confirm FP reduction | None — item 16 implemented |
| **kzalloc_flex** — type-parametric macro (arg 0 is a type, not a variable); doesn't fit `size_args` model | Needs special macro-argument handling |

## Known guard gaps

- **Named-constant guards**: `_condition_has_named_size_guard` credits conservatively; `parsers/constant_resolver.py` resolves via `#include` chain (2 levels, `@lru_cache`). `scan_files(kernel_root=...)` passes this through; insufficient constants NOT credited.
- **Macro-wrapped guards**: `_has_sizeof_guard` (Cat I) and `_find_guards_between` (Cat B/C/E/F) both recognise `ceph_decode_need` via `_SIZEOF_GUARD_CALLS` / `_TAINT_GUARD_MACRO_SIZE_ARG`; add new macros there as needed.
- **Unary `!` guards**: `if (!len) break` now credited via `_has_unary_not_on()` as a lower-bound guard. Only for early-exit `if_statement`; `while (!done)` body is not credited (var == 0 there is not a useful forward-path bound).

## Active next steps

1. **Full-pipeline scan of `drivers/net` / `fs/ceph`** — previous Cat-M-only scan found nothing there but showed 38 Cat R + 218 Cat K + large Cat F counts. Run full pipeline with Stage 2 to surface real bugs.
2. **Re-scan `net/bluetooth`** — Stage 2 prompt item 16 (dispatch sub-handler pattern) now implemented. Re-run to confirm FP reduction vs. the 46-finding bt scan; watch for regression on the 2 real bugs (`hci_cmd_status_evt`, `hci_recv_event_data`).
3. **Re-scan `drivers/net`** — skb_put/skb_push and skb allocator sinks newly added; re-run to surface additional findings in wireless/ethernet RX paths.

**Tool completeness note**: the tool is near the boundary of what single-function + one-hop taint analysis can achieve. The class of bugs it cannot catch (L3-style indirect control: server value affects code path, which corrupts state, which causes later write to overflow) requires true interprocedural analysis — a multi-session architectural change, not an incremental addition.

## Constraints

- Do NOT commit or push unless explicitly asked
- Git commits: `Co-Authored-By: Claude Sonnet 4.6 (1M context) <noreply@anthropic.com>`
- Update `bc_category_review_brief.md` whenever categories, SMT properties, or Stage 2 prompt items change
- Test suite: `python3 tests/run_all.py` — excludes Stage 2 (API cost); 84/84 Stage 1 tests currently
- Config: `bc_config.yaml` in project root; output: `bc_runs/`

## Recently completed (since ~Nov 2026)

- **Category M** — `%s` over-read via format string; `_FORMAT_SINK_FNS`, `_percent_s_arg_indices`, `_extract_format_string`; pointer-kind taint only; 84/84 tests.
- **Cat R complete**: non-compound form (`_rhs_is_self_minus`), signed-param gap (`_build_param_signed`), min-cap guard (second pass in `_find_underflow_guard`), staleness check, Stage 1.7 loop-clobber fix (`protect_at_sink`), Stage 1.7 min-cap retirement (static trust). All cross-var guarded Cat R findings now retire at Stage 1.7.
- **Unary `!` guard recognition** — `_has_unary_not_on()`; credited as lower-bound guard by `_find_guards_between`.
- **Categories I–K, J, L** — all implemented; details in git log.
- **Stage 1.5 TX-path pre-filter** — `_DRIVER_TX_PATH_CALLS` set: `netif_tx_wake_queue`, `ieee80211_tx_status` family (6 variants), `ieee80211_free_txskb`, `mt76_tx_status_check`. Functions calling these are tagged `is_request_builder=True` and auto-dismissed by Stage 2 before LLM call. Verified against drivers/net scan: 0 false suppressions; 4 FP functions (7 FPs) correctly pre-filtered. `_fn_calls_request_builder` renamed to `_fn_is_write_path`; `_WRITE_PATH_CALLS` union covers both protocol request builders and driver TX indicators. 84/84 tests.
- **New DANGEROUS_SINKS** — `kcalloc_node`, `kvcalloc`, `kvmalloc_array` (counted allocators); skb allocator family (`alloc_skb`, `netdev_alloc_skb`, `dev_alloc_skb`, `__dev_alloc_skb`, `__netdev_alloc_skb`, `napi_alloc_skb`); skb expansion sinks (`skb_put`, `__skb_put`, `skb_push`, `__skb_push`, `skb_put_data`, `__skb_put_data`).  Skb expansion fires Cat B with tailroom-specific note in Stage 2.  84/84 tests.
- **Stage 2 prompt item 16 (2g)** — dispatch-validated sub-handler pattern: `hci_ev_*`/`hci_rp_*`/`hci_cc_*` and `nfsd4_*` handlers receive pre-validated typed data from the dispatcher; findings on initial struct fields are FPs across ALL categories. Task item 2g triggers on function signature and naming convention.
- **Scan results**: `fs/smb/client` (82 real bugs, full-pipeline), `fs/nfs` (7 real bugs), `net/wireless`+`drivers/gpu/drm`+`net/sunrpc` (477 real bugs), `net/bluetooth` (2 real bugs, dispatch-layer gap now addressed by item 16). Handover writeups in respective `bc_runs/` directories.
