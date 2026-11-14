"""Stage 1: Intra-procedural taint scanner + cross-function propagation (Cat A, B, C)."""

import json
import subprocess
import sys
from pathlib import Path

from bounds_checker.parsers.taint_scanner import (
    scan_files, scan_copy_user_files, scan_g3_files,
    TAINT_SOURCES, DANGEROUS_SINKS,
)
from bounds_checker.parsers.cross_function import build_param_sink_map, scan_cross_function_calls
from bounds_checker.report import write_reports


def _get_kernel_git_info(kernel_src):
    """
    Collect git metadata from the kernel source tree.

    Returns a dict with:
      version  — output of `git describe --always --tags`
      branch   — current branch name
      commits  — list of (hash, subject) tuples for commits since the upstream
                 tracking branch (or origin/master / origin/main as fallbacks)
      base_ref — the ref used as the divergence base, or '' if none found
    """
    base = str(kernel_src)
    info = {'version': '', 'branch': '', 'commits': [], 'base_ref': ''}

    def _git(*args):
        try:
            r = subprocess.run(
                ['git', '-C', base] + list(args),
                capture_output=True, text=True, timeout=10,
            )
            return r.stdout.strip() if r.returncode == 0 else ''
        except Exception:
            return ''

    info['version'] = _git('describe', '--always', '--tags')
    info['branch']  = _git('rev-parse', '--abbrev-ref', 'HEAD')

    # Try upstream tracking ref first, then common origin names
    raw = ''
    for ref in ('@{upstream}', 'origin/master', 'origin/main'):
        raw = _git('log', '--oneline', f'{ref}..HEAD')
        if raw or _git('rev-parse', '--verify', ref):
            info['base_ref'] = ref
            break

    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(' ', 1)
        info['commits'].append({
            'hash':    parts[0],
            'subject': parts[1] if len(parts) > 1 else '',
        })

    return info


_IS_TTY = sys.stdout.isatty()


def _progress_wrap(paths, label, verbose=False):
    """
    Yield paths while printing in-place percentage progress on stdout.

    In verbose mode or when stdout is not a TTY (piped/redirected), prints
    the label once and yields silently — avoids cluttering log files with CR.
    """
    total = len(paths)
    if not total:
        return

    if verbose or not _IS_TTY:
        print(label)
        yield from paths
        return

    prev_pct = -1
    for i, path in enumerate(paths):
        pct = min(99, i * 100 // total)
        if pct != prev_pct:
            print(f'\r{label} {pct:3d}%', end='', flush=True)
            prev_pct = pct
        yield path
    print(f'\r{label} 100%')


def run(cfg, run_dir, verbose=False, write_report=True):
    """
    Scan all .c and .h files in the configured targets for taint flows.
    Writes stage1_taint_scan.json to run_dir and returns the output dict.
    """
    kernel_src = Path(cfg['kernel_source'])
    cats = set(cfg.get('categories', []))
    source_dirs  = cfg['target'].get('source_dirs', [])
    source_paths = cfg['target'].get('source_paths', [])  # resolved Path objects

    if not source_dirs and not source_paths:
        print("Stage 1: no source directories or files configured")
        return None

    # Collect candidate .c/.h files
    c_paths = []
    for d in source_dirs:
        dpath = kernel_src / d
        if not dpath.exists():
            print(f"  Warning: source_dir not found: {dpath}")
            continue
        c_paths.extend(sorted(dpath.rglob('*.c')) + sorted(dpath.rglob('*.h')))
    for sp in source_paths:
        if sp.is_file():
            if sp.suffix in ('.c', '.h'):
                c_paths.append(sp)
        elif sp.is_dir():
            c_paths.extend(sorted(sp.rglob('*.c')) + sorted(sp.rglob('*.h')))

    # Deduplicate (a file might match both a source_dir glob and a source_path)
    seen, deduped = set(), []
    for p in c_paths:
        if p not in seen:
            seen.add(p)
            deduped.append(p)
    c_paths = deduped

    if not c_paths:
        print("Stage 1: no .c/.h files found")
        return None

    git_info = _get_kernel_git_info(kernel_src)
    if git_info['version']:
        branch_str = f"  branch: {git_info['branch']}" if git_info['branch'] else ''
        print(f"  Kernel: {git_info['version']}{branch_str}")

    # Build a human-readable label for what we're scanning.
    _scan_targets = list(source_dirs) + [str(p) for p in source_paths]
    _pfx_intra = f"  Scanning {len(c_paths)} file(s) in {', '.join(_scan_targets)} ..."
    # Skip Cat I sub-scan when 'I' is not in the requested categories (efficiency).
    _run_cat_i = not cats or 'I' in cats
    findings_intra = scan_files(
        _progress_wrap(c_paths, _pfx_intra, verbose),
        verbose=verbose,
        _run_cat_i=_run_cat_i,
        kernel_root=cfg.get('kernel_source'),
    )
    for f in findings_intra:
        f['propagation'] = 'intra'

    # Cross-function taint propagation
    _pfx_psm = f"  Building parameter sink map ({len(c_paths)} file(s)) ..."
    param_sink_map = build_param_sink_map(
        _progress_wrap(c_paths, _pfx_psm, verbose), verbose=verbose
    )
    n_propagating = sum(len(v) for v in param_sink_map.values())
    print(f"  {len(param_sink_map)} function(s) with "
          f"{n_propagating} taint-propagating parameter(s)")

    _pfx_xfn = "  Scanning call sites for cross-function flows ..."
    findings_cross = scan_cross_function_calls(
        _progress_wrap(c_paths, _pfx_xfn, verbose), param_sink_map, verbose=verbose
    )

    # G1 / G2: user-copy return-value and size-validation checks
    _G_CATS = {'G1', 'G2'}
    active_g = cats & _G_CATS
    findings_g = []
    if active_g:
        g_label = '/'.join(sorted(active_g))
        _pfx_g = f"  Scanning for {g_label} (user-copy correctness) ..."
        findings_g = scan_copy_user_files(
            _progress_wrap(c_paths, _pfx_g, verbose), active_g, verbose=verbose
        )

    # G3: kmalloc'd struct with unzeroed padding → copy_to_user infoleak
    findings_g3 = []
    if not cats or 'G3' in cats:
        _pfx_g3 = f"  Scanning for G3 (kmalloc + copy_to_user infoleak) ..."
        findings_g3 = scan_g3_files(
            _progress_wrap(c_paths, _pfx_g3, verbose), verbose=verbose
        )

    all_findings = findings_intra + findings_cross + findings_g + findings_g3

    # Filter to only the requested categories so the output and report are focused.
    if cats:
        all_findings   = [f for f in all_findings   if f['category'] in cats]
        findings_intra = [f for f in findings_intra if f['category'] in cats]
        findings_cross = [f for f in findings_cross if f['category'] in cats]
        findings_g     = [f for f in findings_g     if f['category'] in cats]
        findings_g3    = [f for f in findings_g3    if f['category'] in cats]

    # Categorize counts
    by_category = {}
    for f in all_findings:
        cat = f['category']
        by_category.setdefault(cat, []).append(f)

    _print_summary(findings_intra, findings_cross, findings_g + findings_g3,
                   by_category, c_paths)

    output = {
        'stage':                'taint_scan',
        'files_scanned':        len(c_paths),
        'source_dirs':          _scan_targets,
        'kernel_source':        str(kernel_src),
        'kernel_git':           git_info,
        'findings_count':       len(all_findings),
        'findings_intra':       len(findings_intra),
        'findings_cross':       len(findings_cross),
        'findings_g':           len(findings_g) + len(findings_g3),
        'findings':             all_findings,
    }

    out_path = Path(run_dir) / 'stage1_taint_scan.json'
    out_path.write_text(json.dumps(output, indent=2))
    print(f"\nStage 1 output: {out_path}")

    # Write static-analysis-only report (superseded if Stage 2 runs)
    if write_report:
        write_reports(run_dir, output,
                      {'analyses': [], 'model': '—', 'functions_analyzed': 0})
    return output


def _print_summary(findings_intra, findings_cross, findings_g, by_category, c_paths):
    all_findings = findings_intra + findings_cross + findings_g
    total    = len(all_findings)
    guarded  = sum(1 for f in all_findings if f['possibly_guarded'])
    overflow = sum(1 for f in all_findings if f.get('overflow'))

    print(f"\n{'─'*60}")
    print(f"  Taint scan: {total} finding(s) in {len(c_paths)} file(s)")
    print(f"  Intra-procedural: {len(findings_intra)}   "
          f"Cross-function: {len(findings_cross)}   "
          f"G1/G2: {len(findings_g)}   "
          f"Integer-overflow: {overflow}")
    print(f"  Unguarded: {total - guarded}   Possibly guarded: {guarded}")
    print()

    for cat in sorted(by_category):
        label = {
            'A':  'Cat A — server offset → pointer → memory op',
            'B':  'Cat B — server value → size/alloc argument',
            'C':  'Cat C — server value → array subscript',
            'D':  'Cat D — strlen/strlcpy on server-supplied buffer (no null-termination guarantee)',
            'E':  'Cat E — tainted pointer dereference via ->',
            'F':  'Cat F — server value → loop iteration count',
            'G1': 'Cat G1 — copy_from/to_user return value unchecked (partial copy = success)',
            'G2': 'Cat G2 — unvalidated size argument to copy_from/to_user',
            'G3': 'Cat G3 — kmalloc struct (unzeroed padding) passed to copy_to_user (infoleak)',
            'H':  'Cat H — server value → narrow integer type (silent truncation)',
            'I':  'Cat I — struct field read before sizeof(struct T) header size check',
            'L':  'Cat L — server value → shift amount (undefined behaviour if ≥ width)',
        }.get(cat, f'Cat {cat}')
        entries   = by_category[cat]
        intra_n   = sum(1 for f in entries if f.get('propagation') == 'intra')
        cross_n   = sum(1 for f in entries if f.get('propagation') == 'cross_function')
        ovf_n     = sum(1 for f in entries if f.get('overflow'))
        guarded_n = sum(1 for f in entries if f['possibly_guarded'])
        ovf_str   = f', overflow={ovf_n}' if ovf_n else ''
        print(f"  [{cat}] {label}: {len(entries)} finding(s)"
              f"  (intra={intra_n}, xfn={cross_n}{ovf_str}, {guarded_n} possibly guarded)")
        for f in entries[:8]:
            guard_tag  = ' [guarded?]' if f['possibly_guarded'] else ''
            xfn_tag    = f' → {f["callee_fn"]}()' if f.get('propagation') == 'cross_function' else ''
            short_file = Path(f['file']).name
            print(f"    {f['function']}(){xfn_tag}  {short_file}:{f.get('call_site_line', f['sink_line'])}"
                  f"  via {f['taint_source_fn']}() → {f['sink_fn']}"
                  f"{guard_tag}")
        if len(entries) > 8:
            print(f"    ... and {len(entries) - 8} more")
        print()
