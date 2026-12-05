#!/usr/bin/env python3
"""
Stage 1 scanner test harness.

Runs the taint scanner (and G1/G2 scanner) over probe_stage1.c and checks
findings against the expected table.

Outcome types:
  bug_*     — must produce Cat X, possibly_guarded=False
  guarded_* — must produce Cat X, possibly_guarded=True
  fp_*      — Stage 1 fires (possibly_guarded=True); only Stage 1.7 retires
              it.  These are conservatively flagged findings that are not real
              bugs in this specific case — Stage 2 would call them FP.

Exit code: 0 if all pass, 1 if any fail.
"""
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from bounds_checker.parsers.taint_scanner import scan_files, scan_copy_user_files, scan_g3_files

PROBE = Path(__file__).parent / 'probe_stage1.c'

# ---------------------------------------------------------------------------
# Expected findings table
#
# {'cat': 'X', 'guarded': bool}  — must produce that finding
# 'no_finding'                   — must produce NO finding for ANY category
# ---------------------------------------------------------------------------
EXPECTED = {
    # ── Category A ──────────────────────────────────────────────────────────
    'bug_A_memcpy_src_ptr':         {'cat': 'A', 'guarded': False},
    'bug_A_memcpy_dst_ptr':         {'cat': 'A', 'guarded': False},
    'guarded_A_bounded_ptr':        {'cat': 'A', 'guarded': True},

    # ── Category B ──────────────────────────────────────────────────────────
    'bug_B_kmalloc':                {'cat': 'B', 'guarded': False},
    'bug_B_overflow':               {'cat': 'B', 'guarded': False},
    'guarded_B_bounded':            {'cat': 'B', 'guarded': True},
    # Stage 1 fires on kmalloc_array(tainted_count, ...) — the count is
    # server-supplied and unvalidated even though the multiplication is safe.
    'fp_B_kmalloc_array':           {'cat': 'B', 'guarded': False},

    # ── skb expansion sinks (Cat B) ─────────────────────────────────────────
    # skb_put(skb, hw_len) with no guard — len > tailroom → BUG_ON panic.
    'bug_B_skb_put':                {'cat': 'B', 'guarded': False},
    # min(len, 1500) caps len before skb_put — scanner credits as guard.
    'guarded_B_skb_put_min':        {'cat': 'B', 'guarded': True},
    # alloc_skb(hw_len, ...) with no upper-bound check on packet length.
    'bug_B_alloc_skb':              {'cat': 'B', 'guarded': False},
    # netdev_alloc_skb(dev, hw_len) — size is arg 1; unvalidated hw length.
    'bug_B_netdev_alloc_skb':       {'cat': 'B', 'guarded': False},

    # ── kvcalloc: new counted allocator variant (Cat B) ─────────────────────
    # kvcalloc(tainted_count, sizeof(T), gfp) — count is unvalidated.
    'bug_B_kvcalloc':               {'cat': 'B', 'guarded': False},

    # ── Category C ──────────────────────────────────────────────────────────
    'bug_C_subscript':              {'cat': 'C', 'guarded': False},
    'guarded_C_bounded':            {'cat': 'C', 'guarded': True},
    # Stage 1 fires even with a bitmask; Stage 1.7 proves it safe.
    'fp_C_masked':                  {'cat': 'C', 'guarded': False},

    # ── Category D ──────────────────────────────────────────────────────────
    'bug_D_strlen':                 {'cat': 'D', 'guarded': False},
    # Discarded memchr is NOT a guard — finding survives with guarded=False.
    'bug_D_memchr_discarded':       {'cat': 'D', 'guarded': False},
    # Checked memchr/strnlen: Stage 1 fires with guarded=True; Stage 2 dismisses.
    'guarded_D_memchr_checked':     {'cat': 'D', 'guarded': True},
    'guarded_D_strnlen_checked':    {'cat': 'D', 'guarded': True},

    # ── Category E ──────────────────────────────────────────────────────────
    'bug_E_field_deref':            {'cat': 'E', 'guarded': False},
    'guarded_E_bounded':            {'cat': 'E', 'guarded': True},

    # ── Category F ──────────────────────────────────────────────────────────
    'bug_F_loop':                   {'cat': 'F', 'guarded': False},
    'guarded_F_bounded_loop':       {'cat': 'F', 'guarded': True},

    # ── Category G1 ─────────────────────────────────────────────────────────
    'bug_G1_discarded':             {'cat': 'G1', 'guarded': False},
    'bug_G1_unchecked_assign':      {'cat': 'G1', 'guarded': False},
    'fp_G1_checked':                'no_finding',

    # ── Category G2 ─────────────────────────────────────────────────────────
    'bug_G2_unvalidated_size':      {'cat': 'G2', 'guarded': False},
    'fp_G2_bounded':                'no_finding',

    # ── Category G3 — kmalloc + copy_to_user infoleak ───────────────────────
    'bug_G3_kmalloc_struct':        {'cat': 'G3', 'guarded': False},
    'fp_G3_kzalloc':                'no_finding',   # kzalloc zeroes padding
    'fp_G3_memset':                 'no_finding',   # memset(0) before copy
    'fp_G3_no_field_writes':        'no_finding',   # no struct field usage

    # ── Category H ──────────────────────────────────────────────────────────
    'bug_H_u32_to_u16':             {'cat': 'H', 'guarded': False},
    'bug_H_u16_to_u8':             {'cat': 'H', 'guarded': False},
    'fp_H_same_width':              'no_finding',
    'fp_H_widening':                'no_finding',
    # ── Cat H sign-conversion cases ─────────────────────────────────────
    'bug_H_u32_to_int':             {'cat': 'H', 'guarded': False},
    'fp_H_u16_to_int':              'no_finding',   # widening (16→32), MSB safe

    # ── Category L ──────────────────────────────────────────────────────────
    'bug_L_left_shift':             {'cat': 'L', 'guarded': False},
    'bug_L_right_shift':            {'cat': 'L', 'guarded': False},
    'guarded_L_bounded':            {'cat': 'L', 'guarded': True},
    # Stage 1 fires even with a bitmask; Stage 1.7 proves it safe.
    'fp_L_masked':                  {'cat': 'L', 'guarded': False},

    # ── min()/min_t()/clamp() ceiling guards ────────────────────────────────
    # In-place min before kmalloc — upper-bound guard credited.
    'guarded_B_min':                {'cat': 'B', 'guarded': True},
    # In-place min_t before kmalloc — upper-bound guard credited (tests min_t variant).
    'guarded_B_min_t':              {'cat': 'B', 'guarded': True},
    # min inside a branch that doesn't dominate the sink — not a guard.
    'bug_B_min_nondominant':        {'cat': 'B', 'guarded': False},

    # ── Provenance-based taint (Step 2 of alias analysis) ────────────────
    # u8 field from smb2_read_rsp (in _SERVER_RESPONSE_STRUCTS) — tainted
    # without any endian helper, via struct provenance.
    'bug_B_provenance_u8':          {'cat': 'B', 'guarded': False},
    'guarded_B_provenance_u8':      {'cat': 'B', 'guarded': True},
    # local_state is NOT in the table — no taint, no finding.
    'fp_provenance_local_struct':   'no_finding',

    # ── Category I: while/for sizeof guards ────────────────────────────────
    # while condition with sizeof(*rsp) guards the loop body.
    'guarded_I_while_sizeof':        {'cat': 'I', 'guarded': True},
    # for condition with sizeof(struct T) guards the loop body.
    'guarded_I_for_sizeof':          {'cat': 'I', 'guarded': True},
    # standalone guard macro (ceph_decode_need style) with sizeof in args.
    'guarded_I_macro_guard':         {'cat': 'I', 'guarded': True},

    # ── Category K: zero server-step causes infinite loop ───────────────────
    # `ptr += le16_to_cpu(...)` inside while — no lower-bound guard.
    'bug_K_zero_step':               {'cat': 'K', 'guarded': False},
    # `len < 1` before the advancement — lower bound established.
    'guarded_K_zero_step':           {'cat': 'K', 'guarded': True},
    # `if (!len) break` — unary-not guard must be credited as lower-bound.
    'guarded_K_unary_not':           {'cat': 'K', 'guarded': True},
    # `if (!count) return` before kmalloc — unary-not lower-bound guard.
    'guarded_B_unary_not':           {'cat': 'B', 'guarded': True},

    # ── Category J: server-supplied count → scalar output pointer parameter ──
    # *nbytes = le32_to_cpu(...) with no guard.
    'bug_J_unguarded_output':        {'cat': 'J', 'guarded': False},
    # len validated before *nbytes = len.
    'guarded_J_validated_output':    {'cat': 'J', 'guarded': True},

    # ── Category R: remaining-length underflow in loop ───────────────────────
    # `remaining -= len` in a loop, no cross-variable guard.
    'bug_R_no_guard':                {'cat': 'R', 'guarded': False},
    # `if (len > remaining) return` before the subtraction — subtrahend on
    # left, early exit with '>'.
    'guarded_R_exit_check':          {'cat': 'R', 'guarded': True},
    # `if (remaining < len) return` — minuend on left, early exit with '<'.
    'guarded_R_alt_form':            {'cat': 'R', 'guarded': True},
    # subtraction inside `if (remaining >= len)` body.
    'guarded_R_body_enclose':        {'cat': 'R', 'guarded': True},
    # remaining -= len outside any loop — not a Cat R finding.
    'fp_R_outside_loop':             'no_finding',
    # Pattern 1: step = min_t(len, remaining) before remaining -= step.
    # _find_underflow_guard second pass credits min_t cap as a guard.
    'guarded_R_min_cap_sub':         {'cat': 'R', 'guarded': True},
    # Pattern 2: remaining -= min_t(remaining, len) — inline min bounds the decrement.
    # Cat R suppressed when minuend appears in min/min_t RHS.
    'fp_R_inline_min':               'no_finding',
    # Signed function parameter `ssize_t remaining` — _build_param_signed must
    # add it to signed_vars so Cat R is suppressed (post-subtraction < 0 is valid).
    'fp_R_signed_param':             'no_finding',
    # Non-compound form: `remaining = remaining - len` without guard.
    'bug_R_noncompound':             {'cat': 'R', 'guarded': False},
    # Non-compound form with cross-variable guard before it.
    'guarded_R_noncompound':         {'cat': 'R', 'guarded': True},
    # Non-compound reversed: `remaining = len - remaining` — minuend is len, not remaining.
    'fp_R_noncompound_reversed':     'no_finding',
    # Fresh write to remaining between guard and subtraction — guard is stale.
    # Without staleness check: possibly_guarded=True (wrong).
    'bug_R_stale_guard_min':         {'cat': 'R', 'guarded': False},

    # ── Category M: tainted pointer reaching %s in format string ──────────
    # printk("%s", tainted_ptr) — pointer taint, no NUL-term guard.
    'bug_M_printk_s':                {'cat': 'M', 'guarded': False},
    # cifs_dbg(VFS, "..%s..", tainted_ptr) — format arg index 1.
    'bug_M_cifs_dbg_s':              {'cat': 'M', 'guarded': False},
    # strnlen before the %s — _find_string_guard credits the guard.
    'guarded_M_strnlen':             {'cat': 'M', 'guarded': True},
    # %.*s is bounded — no Cat M.
    'fp_M_bounded_format':           'no_finding',
    # integer taint reaching %d — not pointer, no Cat M.
    'fp_M_integer_not_pointer':      'no_finding',

    # ── Macro guard for taint categories (Cat B/C/E/F) ─────────────────────
    # ceph_decode_need(&p, end, count, bad) bounds count from above.
    'guarded_B_ceph_decode_need':    {'cat': 'B', 'guarded': True},

    # ── Output-parameter taint (ceph_decode_*_safe / xdr_stream_decode_u*) ──
    # ceph_decode_32_safe writes the decoded value via the third argument.
    # The scanner must track that variable as tainted.
    'bug_B_output_param_taint':      {'cat': 'B', 'guarded': False},

    # ── while/for loop conditions as taint-value guards (Cat B/C/E/F) ───────
    # while (count < 64) { kmalloc(count * size) } — body is guarded.
    'guarded_B_while_bounded':       {'cat': 'B', 'guarded': True},
    # for (; off < 4096; off++) { kmalloc(off * size) } — body is guarded.
    'guarded_B_for_bounded':         {'cat': 'B', 'guarded': True},
    # while (count < 64) { count++; } kmalloc(count * size) — sink is outside
    # the loop body; the while condition does NOT guard it.
    'bug_B_while_notbody':           {'cat': 'B', 'guarded': False},

    # ── Category I: named-constant guard ────────────────────────────────────
    # recv_len < MY_STRUCT_MIN_SIZE (identifier, not sizeof) — credited conservatively.
    'guarded_I_named_constant':     {'cat': 'I', 'guarded': True},

    # ── Category I: field read before sizeof header check (alias Step 3) ──
    # First field access before sizeof guard — Cat I unguarded.
    'bug_I_field_before_sizeof':    {'cat': 'I', 'guarded': False},
    # sizeof guard before first field read — Cat I guarded.
    'guarded_I_sizeof_before_read': {'cat': 'I', 'guarded': True},
    # sizeof(*rsp) form — also guarded.
    'guarded_I_sizeof_star_ptr':    {'cat': 'I', 'guarded': True},
    # local_state NOT in _SERVER_RESPONSE_STRUCTS — no Cat I.
    'fp_I_local_struct':            'no_finding',

    # ── Alias root tracking (alias Step 4) ──────────────────────────────
    # sizeof(*alias) guards rsp via same root buffer — guarded.
    'guarded_I_sizeof_via_alias':     {'cat': 'I', 'guarded': True},
    # alias cast from different buffer — guard does not cross to rsp.
    'bug_I_alias_different_root':     {'cat': 'I', 'guarded': False},

    # ── Cross-type alias guards (alias Step 5) ───────────────────────────
    # sizeof(*read) [80 bytes] protects err->field [72 bytes] — guarded.
    'guarded_I_cross_type_larger_guard': {'cat': 'I', 'guarded': True},
    # sizeof(*err) [72 bytes] does NOT protect read->field [80 bytes].
    'bug_I_cross_type_smaller_guard':    {'cat': 'I', 'guarded': False},
    # NULL-init then assignment establishes alias root — guarded via assignment.
    'guarded_I_alias_via_assignment':    {'cat': 'I', 'guarded': True},
}


def run():
    # Stage 1 taint scanner (A, B, C, D, E, F, H, I, L)
    findings = scan_files([str(PROBE)])
    # G1/G2 live in a separate scanner pass
    findings += scan_copy_user_files(
        [str(PROBE)], cats={'G1', 'G2'})
    # G3: kmalloc + copy_to_user infoleak
    findings += scan_g3_files([str(PROBE)])

    # Group by (function, category)
    by_fn_cat = defaultdict(list)
    for f in findings:
        by_fn_cat[(f['function'], f['category'])].append(f)

    by_fn = defaultdict(list)
    for f in findings:
        by_fn[f['function']].append(f)

    rows = []
    passed = failed = 0

    for fn, exp in sorted(EXPECTED.items()):
        if exp == 'no_finding':
            if by_fn[fn]:
                cats = ', '.join(sorted({f['category'] for f in by_fn[fn]}))
                rows.append(('FAIL', fn, f'expected no finding, got Cat {cats}'))
                failed += 1
            else:
                rows.append(('.   ', fn, 'no finding (correct)'))
                passed += 1
        else:
            cat = exp['cat']
            want_guarded = exp['guarded']
            matches = by_fn_cat.get((fn, cat), [])
            if not matches:
                all_cats = sorted({f['category'] for f in by_fn[fn]})
                rows.append(('FAIL', fn,
                             f'expected Cat {cat} finding, got nothing '
                             f'(all: {all_cats})'))
                failed += 1
                continue
            hit = next(
                (f for f in matches if bool(f.get('possibly_guarded')) == want_guarded),
                matches[0],
            )
            got_guarded = bool(hit.get('possibly_guarded'))
            if got_guarded != want_guarded:
                rows.append(('FAIL', fn,
                             f'Cat {cat} found but guarded={got_guarded}, '
                             f'want guarded={want_guarded}'))
                failed += 1
            else:
                g = 'guarded' if got_guarded else 'unguarded'
                rows.append(('.   ', fn, f'Cat {cat} {g} (correct)'))
                passed += 1

    w = max(len(r[1]) for r in rows)
    for mark, fn, msg in rows:
        print(f"{mark} {fn:{w}}  {msg}")

    # Warn about unexpected findings from functions not in EXPECTED
    unexpected_fns = set(by_fn) - set(EXPECTED)
    if unexpected_fns:
        print()
        for fn in sorted(unexpected_fns):
            cats = ', '.join(sorted({f['category'] for f in by_fn[fn]}))
            print(f"WARN unlisted {fn:{w}}  Cat {cats}")

    print(f"\n{passed} pass, {failed} fail")
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(run())
