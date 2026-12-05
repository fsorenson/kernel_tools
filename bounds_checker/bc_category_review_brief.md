# Bounds checker — category list for completeness review

A static analyzer for Linux kernel C (tree-sitter, no compilation).

**Stage 1** is a per-function taint/pattern scanner with a one-hop cross-function
pass.  **Stage 1.5** annotates findings in static functions with call-site context
and pre-filters write-side functions before Stage 2 sees them.  **Stage 1.6** runs
one LLM call per unique source file to classify its role (request encoder vs.
response parser) and inject protocol context.  **Stage 1.7** refines surviving
findings with a Z3 SMT solver.  **Stage 2** sends the refined set to an LLM for
adjudication.

---

## Taint model

A value is tainted if it comes from a scalar endian helper —
`get_unaligned_{le,be}{8,16,32,64}()`, `{le,be}{16,32,64}_to_cpu()`, `ntohs/ntohl`
— or is derived from one by arithmetic.

Taint propagates through:
- Arithmetic on tainted values (`+`, `-`, `*`, `>>`, `|`, `&`)
- Assignment to a narrower type (also triggers Cat H `narrowed_value`)
- Assignment to a signed type of the same width (also triggers Cat H `sign_conversion`)
- Compound assignments (`|=`, `+=`, etc.)
- Field reads from a struct pointer that is itself derived via tainted offset
  arithmetic (pointer-kind taint)
- One call hop: a tainted argument flows through a callee into a dangerous sink
  in the callee body (cross-function pass, one level deep)

Taint does **not** propagate through:
- Buffers returned by allocators (`kmalloc` etc.) — the returned pointer is in
  bounds by construction regardless of the size argument
- Calls to NUL-terminating converter functions (`cifs_strndup_from_utf16`,
  `cifs_strndup_from_utf8`) — their return value is a kernel-allocated,
  NUL-terminated string safe for `strlen`, regardless of the server-supplied
  length argument
- Values never passing through an endian helper (e.g., a plain struct field read
  that is not endian-converted at this site)
- Transitive taint beyond one call hop

A finding carries a `possibly_guarded` flag when any of the following appear
between the taint source and the sink and dominate the use:

- A relational comparison on the tainted variable in an `if` condition (the
  classic `if (n > MAX) return;` guard)
- A `check_*_overflow()`/`size_{add,mul}()` call referencing the tainted variable
- A ceiling-capping assignment: `V = min(V, LIMIT)`, `V = min_t(type, V, LIMIT)`,
  `V = clamp(V, lo, hi)`, `V = clamp_val(V, lo, hi)`, or `V = clamp_t(type, V, lo, hi)`
  where V is the variable that reaches the sink.  `min`/`min_t` establish an
  upper-bound ceiling; `clamp`/`clamp_val`/`clamp_t` establish both floor and ceiling.

A Cat D finding additionally requires that the guard call's return value is
actually used (a bare `memchr(buf, 0, len);` with no result check is not a guard).

---

## Stage 1: implemented categories

| Cat | Sink | Description |
|---|---|---|
| A | `memcpy`/`memmove`/`memset`/`copy_{to,from}_user` etc. | Tainted value reaches a pointer or length argument of a memory operation |
| B | `kmalloc`/`kzalloc`/`kcalloc`/`kmalloc_array`/`krealloc`/`krealloc_array`/`kvmalloc`/`kvzalloc`/`kvcalloc`/`kvmalloc_array`/`kcalloc_node`/`vmalloc`/`devm_kmalloc`/`devm_kzalloc`/`devm_kcalloc`/`devm_krealloc`/`devm_krealloc_array`/`alloc_skb`/`__alloc_skb`/`netdev_alloc_skb`/`__netdev_alloc_skb`/`napi_alloc_skb`/`dev_alloc_skb`/`__dev_alloc_skb` | Tainted value reaches an allocation size argument; also covers `skb_put`/`skb_push`/`__skb_put`/`__skb_push` (tainted len → BUG_ON panic when len > skb tailroom/headroom) and `skb_put_data`/`__skb_put_data` (size + pointer args) |
| B (OVF) | Same allocators | Size argument is a `*` or `+` expression with a tainted operand and no safe-overflow wrapper; emitted as a separate finding with `overflow=True` |
| C | `arr[idx]` | Tainted value used as an array subscript |
| D | `strlen`/`strlcpy`/`strcat`/`kstrdup` | String function applied to a buffer derived via tainted offset arithmetic, with no prior `strnlen`/`memchr` *whose return value is checked* that establishes a terminator in bounds |
| E | `p->field` | Dereference of a pointer computed from a tainted offset, without first checking the resulting pointer against the packet end |
| F | `for (i = 0; i < n; i++)` | Tainted value used as a loop iteration bound |
| G1 | `copy_{to,from}_user` | Return value discarded or not compared against zero — a partial copy is treated as success |
| G2 | `copy_{to,from}_user` | Size argument is user-supplied and unvalidated at the call site |
| H (narrowing) | declaration / assignment | Tainted wide value stored into a narrower integer type; the truncated value is what later bounds checks see |
| H (sign-conv) | declaration / assignment | Tainted unsigned value stored into a signed local of the **same width**; values with the MSB set become negative, bypassing `if (local > MAX)` ceiling checks.  Not emitted for conventional error-code variable names (`rc`, `ret`, `err`, etc.). |
| L | `x << n` / `x >> n` | Tainted value used as the shift amount without a prior check that it is less than the type width — shifting by ≥ width is undefined behaviour in C |
| I | `ptr->field` on a server-response struct | Field read from a known server-response struct pointer before a `sizeof(struct T)` or `sizeof(*ptr)` header size check; the read itself is OOB if the buffer is shorter than the struct.  Uses `_SERVER_RESPONSE_STRUCTS` provenance table.  `possibly_guarded=True` when a sizeof if-guard appears before the first field access.  Multi-cast variant (Gap P) deferred — requires alias analysis Step 5. |
| R | `remaining -= tainted_len` inside a loop | Unsigned subtraction whose operand is server-supplied wraps to a huge value when `tainted_len > remaining`, causing an infinite loop or corrupted remaining accounting.  Guard: a cross-variable comparison involving both `remaining` and `tainted_len` (e.g. `if (tainted_len > remaining) return` or `if (remaining >= tainted_len) { ... }`).  Non-compound form (`remaining = remaining - len`) is a known gap.  `prop_underflow` (Stage 1.7) covers the outside-loop form. |

### Cross-function pass

After the intra-procedural scan, a second pass enumerates call sites where a
tainted variable is passed as an argument, then scans the callee body for
dangerous sinks that use that parameter.  The resulting findings carry
`propagation: 'cross_function'` and a `callee_fn` label; Stage 1.7 skips them
(both bodies are needed to answer the arithmetic question, and neither alone
suffices).

### Notable suppressions in the taint model

- **Allocator returns** (Cat A/C/E): a pointer returned by `kmalloc` etc. is
  tracked as non-tainted even when its size argument was tainted — the allocation
  itself is in bounds by construction and the finding is already captured at the
  allocation call.
- **NUL-terminating converters**: `cifs_strndup_from_utf16` and
  `cifs_strndup_from_utf8` sanitize potentially-unterminated server data into a
  guaranteed NUL-terminated kernel string.  Taint is cleared from their return
  value so that downstream `strlen` calls on the result are not flagged.
- **`taint_indirect` flag**: when a tainted value is assigned from a field of a
  tainted pointer (`nlen = ea->ea_name_length`), the report marks the taint as
  indirect (`via le16_to_cpu()`) rather than a direct call, since the endian
  helper was not at the assignment line.
- **Cat H sign-conversion / error-code variables**: variable names conventionally
  used for return codes (`rc`, `ret`, `err`, `error`, `retval`, `result`, etc.)
  are excluded from sign-conversion findings.  Storing `le32_to_cpu(status)` in
  `int rc` is intentional kernel idiom; the sign change is by design.
- **Cat L / bitmask guard**: `tag = le16_to_cpu(x) & 0x1f` followed by
  `1 << tag` surfaces as Cat L with `guarded=False` because the scanner's guard
  detection looks for comparisons, not bitwise masks.  Stage 1.7's
  `prop_shift_bounds` retires these — the bitvector model proves `val & 0x1f`
  is always < 32.

---

## Stage 1.5: caller annotation and write-side pre-filter

Two passes run after Stage 1, before Stage 1.7:

**Write-side pre-filter** (`_WRITE_PATH_CALLS`): if any call in a function body
matches a known write-side indicator, every finding in that function is tagged
`is_request_builder=True` and auto-dismissed by Stage 2 without an LLM call.
Two classes of indicator:

- *Protocol request builders* (`_REQUEST_BUILDER_CALLS`): `smb2_plain_req_init`,
  `cifs_buf_get`, `cifs_small_buf_get`, `encode_compound_hdr`, `encode_op_hdr`.
  These only appear inside functions that BUILD an outgoing request; tainted
  values are locally-constructed, not server-supplied.

- *Driver TX-path indicators* (`_DRIVER_TX_PATH_CALLS`): `netif_tx_wake_queue`,
  `ieee80211_tx_status` family (6 variants), `ieee80211_free_txskb`,
  `mt76_tx_status_check`.  Verified against the `drivers/net` scan: 0
  real-bug functions call any of these in their own body.  Excluded from
  the set after finding false suppressions: `netdev_tx_completed_queue`,
  `netdev_sent_queue` (appear in TX completion handlers that also parse
  hardware responses), `netif_wake_queue` (simple, in combined RX+TX
  interrupt handlers), `dev_kfree_skb_irq`, `dev_consume_skb_irq`,
  `ieee80211_tx_info_clear_status`.

**Caller enumeration** (static functions only): for each static function's
findings, all direct call sites are located and each is checked for a guard
on the tainted parameter before the call.  Result: `caller_context` with
`all_callers_guarded` (true/false), call-site count, and per-site guard
detail.  Stage 2 uses `all_callers_guarded=true` to dismiss (item 2d).

**Cat I caller check**: a parallel pass for Cat I findings checks whether
the caller performs a `sizeof(*ptr)` guard before calling the static function,
establishing whether the function is a direct-receiver (real bug) or a
dispatch sub-handler (false positive).

---

## Stage 1.7: SMT refinement

Z3 (bitvector arithmetic, not integer) is run on each surviving finding in a
worker pool before Stage 2 sees it.  The six properties it can decide:

| Property | Claim checked | Retires on UNSAT? |
|---|---|---|
| `negative` | Can this signed value be negative where it reaches a `size_t` sink? | Yes, when Stage 1's verdict was `upper-bound-only-signed` |
| `overflow` | Can this `*` or `+` expression wrap before the allocator or copy sees it? | Yes, when role is `size_mul_overflow` |
| `truncation` | Can this value lose bits that matter when narrowed to the destination type? | Yes, when role is `narrowing_assignment` or `narrowed_value` |
| `guard-transfer` | Does the ceiling the guard established still cover the value reaching the sink? | Yes, when Stage 1's verdict was `covers-base-not-offset` or `stale-redefinition` |
| `shift-bounds` | Can the shift amount reach or exceed the bit-width of the left operand? | Yes, when role is `shift_amount` (Cat L) |
| `underflow` | Can an unsigned `A - B` subtraction wrap because `B > A`? | No — corrects the misleading `safe` verdict from `prop_negative` on unsigned subtraction results; surfaces a witness when wrap is possible, and `safe` when a floor guard provably prevents it |

**Note on Cat R / prop_underflow interaction:** `prop_negative` returns `safe: value is unsigned at the sink` for
any unsigned value — this is correct but misleading when the value was computed
via unsigned subtraction.  `prop_underflow` detects `A - B` (including under
integer-promotion wrapping like `Extract(n, 0, ZeroExt(A) - B)`) and poses
`UGT(B, A)`.  This is satisfiable when no floor guard covers the case.  Cat R
(Stage 1) now detects the loop-body form (`remaining -= tainted_len` inside a
loop) directly, using `_find_underflow_guard` to check for a cross-variable
comparison guard.  `prop_underflow` (Stage 1.7) covers the outside-loop form
where the subtraction result reaches a downstream sink.

Properties that need a buffer size (how big is the destination of this `memcpy`,
how many entries does this table have) are absent — guessing would convert a
sound suppressor into an unsound one.

**Verdicts per finding:** `safe` (UNSAT — property holds for every value the
encoder could not resolve), `witness` (SAT with a concrete server-supplied
assignment that breaks the property), `unknown` (timeout or dependent
counterexample), `not-modelled` (finding type or expression shape not handled).

**Retirement:** a finding is retired (moved to `findings_suppressed`) only when
the property that came back `safe` is the one Stage 1's own verdict rested on.
A size that provably cannot be negative is still a size nobody bounded against
the destination buffer.

**Encoder guarantees:**
- Bitvectors, not unbounded integers — wraparound and truncation are exact.
- Struct field types resolved dynamically by parsing the file's `#include` chain
  (2-hop, LRU-cached); wire-typed fields (`__le32`, `__be16`) are marked as
  genuine server unknowns rather than model gaps.
- Function parameters are included in the declared-type map (not just locals).
- Macro and enum constants (`ALL_CAPS` names) are treated as fixed-but-unknown
  values (`opaque=True`) with type `int` — not guessed widths.
- `sizeof` expressions are typed as `size_t` (unsigned, PTR_BITS), not guessed.

---

## Stage 2: LLM adjudication

The surviving findings (after Stage 1.7) are sent function-by-function to an LLM
with the function source, callee source (one hop), known validator postconditions,
and the SMT verdict (PROVED or COUNTEREXAMPLE with witness, never `unknown`).

Per-finding schema fields: `taint_is_server_supplied`, `bounds_check_present`,
`bounds_check_sufficient`, `smt_witness_reachable` (true/false/null — whether the
LLM verified the SMT witness is reachable), `real_bug`, `impact`, `symptom`,
`suggested_fix`, `cve_pattern`, `notes`.

The analysis task prompt carries 16 numbered items (plus sub-items) covering the
main classes of reasoning error observed in practice:

1. Taint is genuinely server-supplied (vs. a locally-built request)
2. Bounds check present and sufficient (and callee postcondition analysis)
2a. Counterexample test (mandatory for every finding; includes `size=0` / ZERO_SIZE_PTR
    check for Cat B kmalloc-family sinks; skb allocators do not return ZERO_SIZE_PTR
    but alloc an skb with 0 tailroom instead; `skb_put`/`skb_push` sinks panic via
    BUG_ON when len > tailroom, not via NULL deref)
2b. SMT witness reachability
2c. Packet-relative bounds check — `count * sizeof(element) <= received_size`,
    not just `count <= MAX` (the SMT layer cannot see buffer sizes)
2d. Caller-level guard evidence — when Stage 1.5 reports "ALL N sites guarded", the
    static function is always called with the tainted parameter already validated; the
    LLM should dismiss such findings as false_positive.  When "X of N sites guarded",
    the finding is real on the unguarded call paths.
2e. Cat I dispatch-layer check — for Category I findings specifically: determine
    whether the function is a top-level raw-buffer receiver (real bug) or a sub-handler
    called after a dispatch loop that already validated the size (false positive).
    Key signals: does the function receive a typed pointer parameter vs. a raw buffer?
    Does the call site in the provided context perform a sizeof check before calling?
2f. Allocation/write formula mismatch (L3) — opportunistic check for alloc formula
    vs. write formula mismatch when function allocates a count-driven buffer and
    immediately passes it to a callee.
2g. Dispatch sub-handler check — applies when function signature is `(*hdev, void
    *data, skb)` (HCI pattern) or function name follows a known dispatch family
    (`hci_ev_*`, `hci_rp_*`, `hci_cc_*`, `nfsd4_*`).  If the dispatcher pre-validated
    the initial struct bytes (see item 16), findings on fields of that struct are FPs
    for ANY category; findings on subsequent skb-pull data must be assessed normally.
3–11. Real bug, impact, symptom, suggested fix, CVE pattern, validation notes
10. Caps vs. inflations — `if (x > limit) x = limit` reduces x, never inflates it
11. `copy_to_user` with user-controlled size cap is self-limiting
12. Struct cast from server buffer — field reads before the header size check
    (the scanner treats `le16_to_cpu(ptr->field)` as a taint source, not asking
    whether the READ ITSELF is in bounds if the buffer is too short for the struct)
13. Category I — dispatch-layer vs. direct-receiver pattern (see 2e above); the
    scanner detects `ptr->field` reads before `sizeof(*ptr)` guards in the same
    function body; false positive when the dispatcher already validated the size
14. `kmalloc(0)` returns ZERO_SIZE_PTR (non-null, non-dereferenceable); a `if (!p)`
    null check does not exclude this case
15. Unsigned subtraction underflow — `remaining -= server_len` wraps to a huge
    positive value when `server_len > remaining`; the SMT layer cannot flag the
    wrapped unsigned value as dangerous, so Stage 2 must check that
    `remaining >= server_len` was validated before the subtraction
16. Dispatch-validated sub-handler (all categories) — when a function is registered
    in a protocol dispatch table (HCI `hci_ev_table[]` with `HCI_EV_REQ`/`HCI_EV`
    macros, Bluetooth mgmt table, NFSv4 compound op table), the dispatcher
    pre-validates the minimum struct size before calling.  Findings on fields of the
    initial `struct T *ev = data` cast are FPs across ALL categories because the
    dispatcher guaranteed `sizeof(*ev)` bytes.  Findings on subsequent
    `hci_ev_skb_pull()` pulls or remaining `skb` data are NOT covered and require
    per-element validation in the handler.

---

## Designed but not yet implemented

- **G3** — `kmalloc` (not `kzalloc`) of a struct with padding, then
  `copy_to_user`: uninitialized-byte infoleak. Needs per-field write coverage.

- **Category I (multi-cast / Gap P)** — the same field-before-sizeof pattern
  where validation is done through one cast pointer (`smb2_hdr *hdr = buf`) and
  the field read is done through a different-type cast of the same buffer
  (`smb2_read_rsp *rsp = buf; rsp->DataLength`).  A length check via `hdr` may
  or may not establish that `buf` is long enough to hold `smb2_read_rsp`; the
  scanner cannot connect the two pointer names to the same memory without alias
  analysis.  Deferred to alias analysis Step 5.  Stage 2 prompt item 12 covers
  the reasoning gap.

  *Single-cast form now implemented* (see Cat I in the category table above).

- **L3 / allocation-formula vs write-formula mismatch** — caller sizes a buffer
  with formula A (e.g., POSIX xattr layout); callee writes it with formula B
  (CIFS wire layout, larger).  Neither formula is wrong internally; the defect is
  that A < B for large counts.  Two confirmed CIFS instances (both fixed).
  Stage 1 detection deferred (requires cross-call formula comparison — no current
  reuse by other categories).  Stage 2 prompt items 15 and 2f ask the LLM to
  check the pattern opportunistically when it sees allocation + callee with count.

Previously listed here and now implemented: **Category J** (scalar output pointer
write), **Category K** (zero-step loop DoS), **Category M** (`%s` over-read via
format string taint), **Stage 1.5** (caller enumeration + write-side pre-filter).

---

## Current scope limitations (not permanent)

- **Transitive taint beyond one call hop** — the cross-function pass follows
  taint one level into callees.  Extending to two hops would catch vulnerabilities
  buried two wrappers deep, but at significant false-positive cost: intermediate
  functions often validate before passing further.  The higher-value change is
  Stage 1.5 (upward caller enumeration), not deeper callee following.

- **Guards established more than one frame up the call stack** — Stage 1.5
  now enumerates direct callers of static functions and checks for per-site
  guards.  When every call site guards the tainted parameter, Stage 2 dismisses
  the finding (item 2d).  Remaining gap: guards established two or more frames
  up (the caller's caller validates, but Stage 1.5 only looks one hop upward).

## What is deliberately out of scope (current)

- Values that never pass through an endian helper (see taint model and expansion
  notes below)
- Purely local overflow with no server-supplied input — covered by the sibling
  `syntactic_lint` tool (narrow-integer wrap, pointer/length pairing, scan loops)
- Cross-function UAF and refcount accounting (whole-program alias analysis)
- Double-fetch / TOCTOU (requires alias analysis — see alias analysis note below)
- **Integer promotion / architecture-specific multiplication widths**: The Cat B
  (OVF) finder and Stage 1.7 model `sizeof` as `size_t` (PTR_BITS, unsigned),
  which is correct for 64-bit Linux.  When a programmer explicitly intermediate-
  casts both operands to 32-bit (`(int)count * (int)stride`) before passing to
  a `size_t` parameter, the multiplication is done in 32-bit C arithmetic and can
  wrap before implicit widening to `size_t`.  Findings involving such expressions
  are correctly flagged by Cat B (OVF); the SMT verdict depends on whether the
  encoder infers the right width for each operand.  Architecture-specific behavior
  (e.g., `size_t` is 32 or 64 bits) is not modelled.

---

## Potential scope expansions (not yet scheduled)

The following would require deliberate scope decisions.  Each is tracked here to
record the new gaps that would open if the tool expanded in that direction.

### Hardware drivers (MMIO / DMA)

Taint sources would be `readl()`, `readw()`, `readb()`, `ioread32/16/8()`, and
DMA buffer reads (via `dma_sync_*`, URB data pointers, etc.).  These values
arrive from a device rather than a network server, but the downstream concerns
are identical: OOB read/write, integer overflow in allocation sizes.

The endian-helper requirement does not apply here — hardware registers are often
read with raw byte/word operations.  Identifying "which pointer is a device
buffer" requires the same kind of alias/provenance analysis as the u8 struct-field
gap.  A practical starting point would be a hardcoded set of MMIO/DMA access
patterns per driver class.

### Additional filesystems (ext4, XFS, btrfs, NFS)

**NFS** uses `be32_to_cpu`/XDR helpers that are already in `TAINT_SOURCES` —
largely covered today.  **ext4/XFS/btrfs** use `le32_to_cpu` reads from
`struct buffer_head` data — also already covered.  The open question is whether
ALL reads from disk-derived buffers should be tainted (for the on-disk threat
model), not just the multi-byte endian-converted ones.  Expanding would surface
u8 metadata fields (inode flags, directory entry lengths, etc.) that are
currently not tracked.

### Local privilege escalation / user-space data

`get_user(val, user_ptr)` and structs received via `copy_from_user()` are
user-controlled.  All current categories (B, C, F, H, L, etc.) would apply.
G1/G2 already handle the copy operations themselves; this expansion would also
taint the DATA read.  The biggest new concern is ioctl handlers that take struct
arguments from userspace and use fields as sizes, indices, or loop bounds.
Low priority; different threat model (LPE rather than remote exploitation).

### String-parsed taint (kstrtoul, sscanf)

If a server-supplied string is parsed into an integer via `kstrtoul()` or
`sscanf()`, the resulting value is server-controlled but currently not tainted.
Adding these to a `TAINT_SOURCES`-like hook is low complexity.  Rare in kernel
protocol code; only matters if the tool is applied to text-protocol or sysfs
drivers.  Deferred until a concrete case surfaces.

### u8 field reads and known-struct-type list

Single-byte fields (`u8 name_len = rsp->NameLength`) from server response
structs are server-controlled but need no endian conversion.  Tracking these
requires knowing WHICH struct pointers originate from server buffers.  Options:
(a) alias analysis (needed anyway for several other gaps); (b) a
per-subsystem table of known server-response struct types.  Option (b) is
tractable for a focused subsystem (all `smb2_*_rsp` structs, etc.) but does
not scale to kernel-wide use without (a).  Deferred pending alias analysis.

### Alias analysis

Would unlock: (1) u8/struct-field taint sourcing without endian helpers,
(2) G3 infoleak detection (per-field write coverage), (3) double-fetch
detection, (4) the multi-cast struct aliasing variant of Category I.  A
significant investment; the benefit compounds across multiple categories.
Deferred for LLM budget reasons.

---

## The review question

Which classes of kernel bounds, length, offset, or integer-range bug that occur
in real protocol-parsing and driver code are not covered by A–H (including sign-
conversion), L, and the gaps listed above?  For each gap: name the bug class,
give a concrete kernel or CVE example, state the sink and the guard whose absence
defines it, and say whether it is detectable from a single function body given
the taint model above (or whether it requires cross-function, caller-level, or
whole-program information).
