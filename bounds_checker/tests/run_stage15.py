#!/usr/bin/env python3
"""
Stage 1.5 caller enumeration test harness.

Step A: tests find_call_sites() and is_static_fn()
Step B: tests fn_param_names(), identify_taint_param(), annotate_with_guards()

Exit code: 0 if all pass, 1 if any fail.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from kernel_analysis.parsers.c_parser import parse_file, find_functions
from bounds_checker.parsers.taint_scanner import scan_files
from bounds_checker.stages.stage1_5_callers import (
    find_call_sites, is_static_fn,
    fn_param_names, identify_taint_param, annotate_with_guards,
    annotate_findings, _fn_is_write_path,
)

PROBE = Path(__file__).parent / 'probe_callers.c'

EXPECTED_SITES = {
    # caller_fn → arg[0] text
    'caller_guarded':   'h',
    'caller_unguarded': 'h',
}


def run():
    bad = 0
    total = 0

    def check(label, got, want):
        nonlocal bad, total
        total += 1
        if got == want:
            print(f'.  {label}')
        else:
            print(f'FAIL  {label}: expected {want!r}, got {got!r}')
            bad += 1

    tree, source = parse_file(str(PROBE))
    fns = {f['name']: f for f in find_functions(tree, source)}

    # ── Step A: is_static_fn ────────────────────────────────────────────
    check('static_helper is_static',
          is_static_fn(fns['static_helper']['node'], source), True)
    check('caller_guarded is_static',
          is_static_fn(fns['caller_guarded']['node'], source), False)
    check('non_static_helper is_static',
          is_static_fn(fns['non_static_helper']['node'], source), False)

    # ── Step A: find_call_sites ──────────────────────────────────────────
    sites = find_call_sites('static_helper', [PROBE])
    check('call_site_count', len(sites), 2)

    by_caller = {s['caller_fn']: s for s in sites}
    check('caller_fns', set(by_caller), set(EXPECTED_SITES))

    for caller, expected_arg0 in EXPECTED_SITES.items():
        s = by_caller.get(caller, {})
        check(f'{caller} arg[0]',       s.get('args', [''])[0], expected_arg0)
        check(f'{caller} snippet',      bool(s.get('snippet')), True)
        check(f'{caller} line > 0',     (s.get('line') or 0) > 0, True)
        check(f'{caller} arg_names[0]', 'h' in s.get('arg_names', [{}])[0], True)

    check('missing_fn', find_call_sites('no_such_fn', [PROBE]), [])

    # ── Step B: fn_param_names ───────────────────────────────────────────
    helper_params = fn_param_names(fns['static_helper']['node'], source)
    check('static_helper params[0]', helper_params[0], 'h')
    check('static_helper params[1]', helper_params[1], 'extra')
    check('static_helper param_count', len(helper_params), 2)

    # ── Step B: identify_taint_param ────────────────────────────────────
    # Run Stage 1 to get a finding for static_helper.
    findings = scan_files([str(PROBE)])
    helper_findings = [f for f in findings if f['function'] == 'static_helper']
    if not helper_findings:
        print('FAIL  identify_taint_param: no findings for static_helper')
        bad += 1
        total += 1
    else:
        f = helper_findings[0]
        fn_body = fns['static_helper']['body']
        result = identify_taint_param(f, fn_body, source)
        check('taint_param_name',  result[0] if result else None, 'h')
        check('taint_param_index', result[1] if result else None, 0)

    # ── Step B: annotate_with_guards ────────────────────────────────────
    # param_idx=0 corresponds to `h`
    annotate_with_guards(sites, param_idx=0)

    guarded_site   = by_caller.get('caller_guarded', {})
    unguarded_site = by_caller.get('caller_unguarded', {})

    check('caller_guarded guarded',     guarded_site.get('guarded'),   True)
    check('caller_unguarded guarded',   unguarded_site.get('guarded'), False)
    check('caller_guarded guard_kind',  bool(guarded_site.get('guard_kind')), True)

    # annotate_with_guards when param_idx=None → all sites get guarded=None
    none_sites = [dict(s) for s in sites]
    annotate_with_guards(none_sites, param_idx=None)
    check('param_unknown guarded',      none_sites[0].get('guarded'),   None)
    check('param_unknown guard_kind',   none_sites[0].get('guard_kind'), 'param-unknown')

    # ── Step C: annotate_findings ────────────────────────────────────────
    all_findings = scan_files([str(PROBE)])
    annotate_findings(all_findings, [PROBE])

    by_fn = {}
    for f in all_findings:
        by_fn.setdefault(f['function'], []).append(f)

    # static_helper: determinable, 2 call sites, NOT all guarded
    sh = (by_fn.get('static_helper') or [{}])[0]
    ctx = sh.get('caller_context', {})
    check('sh ctx.determinable',       ctx.get('determinable'),       True)
    check('sh ctx.call_site_count',    ctx.get('call_site_count'),    2)
    check('sh ctx.all_callers_guarded', ctx.get('all_callers_guarded'), False)
    check('sh ctx.param_name',         ctx.get('param_name'),         'h')
    check('sh ctx has call_sites',     isinstance(ctx.get('call_sites'), list), True)
    # call_sites should have guarded and guard_kind fields
    site_by_caller = {s['caller_fn']: s for s in ctx.get('call_sites', [])}
    check('sh site caller_guarded.guarded',   site_by_caller.get('caller_guarded',   {}).get('guarded'), True)
    check('sh site caller_unguarded.guarded', site_by_caller.get('caller_unguarded', {}).get('guarded'), False)

    # all_guarded_helper: determinable, 2 call sites, ALL guarded
    ag = (by_fn.get('all_guarded_helper') or [{}])[0]
    ctx_ag = ag.get('caller_context', {})
    check('ag ctx.determinable',        ctx_ag.get('determinable'),        True)
    check('ag ctx.call_site_count',     ctx_ag.get('call_site_count'),     2)
    check('ag ctx.all_callers_guarded', ctx_ag.get('all_callers_guarded'), True)

    # non_static_helper: not determinable (not static)
    ns = (by_fn.get('non_static_helper') or [{}])[0]
    ctx_ns = ns.get('caller_context', {})
    check('ns ctx.determinable', ctx_ns.get('determinable'), False)
    check('ns ctx.reason',       ctx_ns.get('reason'),       'not-static')

    # ── Step D: write-side pre-filter (_fn_is_write_path) ───────────────────
    # tx_path_with_taint calls ieee80211_tx_status_irqsafe — a confirmed
    # TX-path indicator.  _fn_is_write_path() must return True.
    tx_fn = fns.get('tx_path_with_taint')
    if tx_fn is None:
        print('FAIL  tx_path_with_taint not found in probe')
        bad += 1
        total += 1
    else:
        check('tx_path_with_taint is_write_path',
              _fn_is_write_path(tx_fn['body'], source), True)

    # static_helper calls kmalloc (not a TX indicator) — must NOT be flagged.
    sh_fn = fns.get('static_helper')
    if sh_fn:
        check('static_helper is_write_path (should be False)',
              _fn_is_write_path(sh_fn['body'], source), False)

    # annotate_findings must tag tx_path_with_taint findings as is_request_builder.
    tx_findings = [f for f in all_findings if f['function'] == 'tx_path_with_taint']
    if not tx_findings:
        print('FAIL  no findings for tx_path_with_taint (expected Cat B)')
        bad += 1
        total += 1
    else:
        check('tx_path is_request_builder',
              all(f.get('is_request_builder') for f in tx_findings), True)

    print(f'\n{total - bad} pass, {bad} fail')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(run())
