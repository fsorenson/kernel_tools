"""
Stage 2: LLM Deep Analysis for bounds / data validation findings.

Feeds each flagged finding from Stage 1 to an LLM for reasoning about:
  - Whether the tainted value is genuinely server-supplied
  - Whether any present bounds check is actually sufficient
  - Real impact (OOB read/write, integer overflow, undersized allocation, etc.)
  - Suggested fix

Groups findings by function, sends full or windowed source context.

Gated behind --llm flag.  Provider selection via bounds_checker.llm_client:
  GEMINI_API_KEY                → Google Gemini
  ANTHROPIC_VERTEX_PROJECT_ID   → Anthropic via Vertex AI
  ANTHROPIC_API_KEY             → Anthropic direct
"""

import json
import os
import re
import sys
import textwrap
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import nullcontext
from pathlib import Path

from kernel_analysis.parsers.c_parser import _walk, node_text, parse_file, find_functions
from bounds_checker.report import write_reports


_MAX_FN_LINES = 150
_MAX_CALLEE_LINES = 80   # callee helpers are usually compact; show whole body if possible
_WINDOW_LINES = 60
_MAX_GUARD_LINES           = 60   # per-callee body limit for guard callees
_MAX_GUARD_TOTAL_LINES     = 240  # total line budget across all guard callees per function
_CALL_SITE_ENTRY_LINES     = 40   # lines from caller function start (entry-level guards)
_CALL_SITE_PRE_LINES       = 40   # lines immediately before the call site
_MAX_CALL_SITES_SHOWN      = 5    # cap on number of call sites included in the prompt

# Regex for extracting call-site names from annotated source lines.
_CALL_RE = re.compile(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(')

_CATEGORY_LABELS = {
    'A':     'server-supplied value → pointer arithmetic → memory operation',
    'B':     'server-supplied value → size/length/allocation argument',
    'B_OVF': 'integer overflow: server-supplied value in multiplicative/additive size expression',
    'C':     'server-supplied value → array subscript',
    'D':     'strlen/strlcpy on server-supplied pointer without null-termination guarantee',
    'E':     'tainted pointer dereference: struct field access via pointer derived from server offset',
    'F':     'server-supplied value controls loop iteration count without buffer bounds validation',
    'G1':    'copy_from_user/copy_to_user return value unchecked: partial copy treated as success',
    'G2':    'unvalidated size argument to copy_from_user/copy_to_user: user-controlled size',
    'H':     'server-supplied wide value silently truncated to narrower integer type',
    'H_SC':  'server-supplied unsigned value stored in signed type of same width (sign reinterpretation)',
    'L':     'server-supplied value used as shift amount without bounding below type width',
}

_IMPACT_CHOICES = (
    'oob_read', 'oob_write', 'integer_overflow', 'undersized_alloc',
    'stack_overflow', 'info_disclosure', 'none'
)

# SKB tail/head expansion sinks: tainted len → BUG_ON panic when len > tailroom/headroom.
# Not allocators — ZERO_SIZE_PTR logic does not apply; the concern is len > skb capacity.
_SKB_EXPAND_SINKS = frozenset({
    'skb_put', '__skb_put', 'skb_put_data', '__skb_put_data',
    'skb_push', '__skb_push',
})


# ---------------------------------------------------------------------------
# Batched analysis helpers
# ---------------------------------------------------------------------------

# Max findings per LLM call.  Above ~20 the output JSON routinely hits the
# 8192-token cap before all finding objects are written.
_BATCH_SIZE = 20

_ASSESSMENT_SEVERITY = {
    'real_bug': 4, 'mixed': 3, 'needs_validation': 2, 'false_positive': 1, 'error': 0,
}
_CONFIDENCE_ORDER = {'high': 2, 'medium': 1, 'low': 0}


def _analyze_fn(client, model, fn_name, short_file, fn_source, fn_findings,
                verbose, thinking_budget, debug_fh, debug_lock=None,
                fn_index=None, call_site_context=None, pc_mgr=None,
                file_context=None):
    """
    Run LLM analysis for all findings in one function, splitting into batches
    of _BATCH_SIZE when needed.  Batch finding_index values are remapped to
    function-global 1-based indices before merging.
    """
    if len(fn_findings) <= _BATCH_SIZE:
        callee_sources = _collect_callee_sources(fn_findings)
        already_shown = {name for name, _ in callee_sources}
        guard_sources, guard_postconditions = (
            _collect_guard_sources(fn_source, fn_name, fn_findings, fn_index,
                                   already_shown, pc_mgr)
            if fn_index else ({}, {})
        )
        prompt = _build_prompt(fn_name, short_file, fn_source, fn_findings,
                               callee_sources, guard_sources, call_site_context,
                               guard_postconditions, file_context)
        return _call_llm(client, model, prompt, verbose,
                         n_findings=len(fn_findings),
                         thinking_budget=thinking_budget,
                         debug_fh=debug_fh,
                         fn_label=f"{fn_name}() [{short_file}]",
                         debug_lock=debug_lock)

    total     = len(fn_findings)
    n_batches = (total + _BATCH_SIZE - 1) // _BATCH_SIZE
    all_fr    = []
    assessments = []
    confidences = []
    notes     = []

    for b, batch_start in enumerate(range(0, total, _BATCH_SIZE), 1):
        batch = fn_findings[batch_start:batch_start + _BATCH_SIZE]
        label = f"{fn_name}() [{short_file}] batch {b}/{n_batches}"
        callee_sources = _collect_callee_sources(batch)
        already_shown = {name for name, _ in callee_sources}
        guard_sources, guard_postconditions = (
            _collect_guard_sources(fn_source, fn_name, batch, fn_index,
                                   already_shown, pc_mgr)
            if fn_index else ({}, {})
        )
        prompt = _build_prompt(fn_name, short_file, fn_source, batch,
                               callee_sources, guard_sources, call_site_context,
                               guard_postconditions)

        if verbose:
            print(f"[b{b}/{n_batches}]", end=' ', flush=True)

        result = _call_llm(client, model, prompt, verbose,
                           n_findings=len(batch),
                           thinking_budget=thinking_budget,
                           debug_fh=debug_fh,
                           fn_label=label,
                           debug_lock=debug_lock)

        # Remap batch-local 1-based finding_index to function-global 1-based
        for fr in result.get('findings', []):
            fr['finding_index'] = fr.get('finding_index', 0) + batch_start
        all_fr.extend(result.get('findings', []))
        assessments.append(result.get('assessment', 'error'))
        confidences.append(result.get('confidence', 'low'))
        notes.append(result.get('overall_notes', ''))

    merged_assessment  = max(assessments, key=lambda a: _ASSESSMENT_SEVERITY.get(a, 0))
    merged_confidence  = min(confidences, key=lambda c: _CONFIDENCE_ORDER.get(c, 0))
    merged_notes       = ' | '.join(n for n in notes if n)

    # Normalize: the per-finding real_bug flags are more reliable than the
    # top-level summary field — the LLM sometimes forgets to update the
    # summary after reasoning its way to a false positive.  Derive the
    # assessment from the findings when any exist.
    if all_fr:
        n_bugs = sum(1 for f in all_fr if f.get('real_bug'))
        if n_bugs == 0:
            merged_assessment = 'false_positive'
        elif n_bugs == len(all_fr):
            merged_assessment = 'real_bug'
        else:
            merged_assessment = 'mixed'

    return {
        'assessment':   merged_assessment,
        'confidence':   merged_confidence,
        'overall_notes': merged_notes,
        'findings':     all_fr,
    }


# ---------------------------------------------------------------------------
# Stage entry point
# ---------------------------------------------------------------------------

def run(cfg, run_dir, stage1_output, verbose=False, debug=False, thinking_budget=0, n_workers=1):
    """
    Analyze Stage 1 taint findings with the LLM.

    stage1_output: dict from stage1_taint_scan.run() or loaded from JSON.
    """
    if not cfg.get('llm', {}).get('enabled'):
        print("Stage 2 (LLM): disabled — pass --llm to enable")
        return None

    cfg_model = cfg.get('llm', {}).get('model')

    all_findings = stage1_output.get('findings', [])
    if not all_findings:
        print("Stage 2 (LLM): no findings to analyze.")
        return None

    # Optionally restrict LLM analysis to a subset of categories.
    llm_cats = cfg.get('llm', {}).get('categories')
    if llm_cats:
        llm_cat_set = set(llm_cats)
        findings = [f for f in all_findings if f['category'] in llm_cat_set]
        if not findings:
            print(f"Stage 2 (LLM): no findings for LLM categories "
                  f"{', '.join(sorted(llm_cat_set))}.")
            return None
    else:
        llm_cat_set = None
        findings = all_findings

    try:
        from bounds_checker.llm_client import make_client
        client, model = make_client(model=cfg_model)
    except RuntimeError as e:
        print(f"Stage 2 (LLM): {e}", file=sys.stderr)
        return None

    if thinking_budget and thinking_budget < 1024:
        thinking_budget = 1024

    # Group by (function, file)
    fn_groups = defaultdict(list)
    for f in findings:
        fn_groups[(f['function'], f['file'])].append(f)

    workers_str = f', {n_workers} workers' if n_workers > 1 else ''
    suffix = (f', extended thinking ({thinking_budget} tokens)' if thinking_budget
              else ', debug' if debug else '')
    cat_str = (f', cats={",".join(sorted(llm_cat_set))}'
               f' ({len(findings)}/{len(all_findings)} findings)'
               if llm_cat_set else '')
    provider_tag = f" [{client.provider}]" if client.provider != 'anthropic' else ''
    print(f"Stage 2 (LLM): analyzing {len(fn_groups)} function(s) with {model}{provider_tag}{suffix}{workers_str}{cat_str}")

    run_dir = Path(run_dir)
    debug_path = run_dir / 'stage2_llm_analysis.debug'
    debug_fh = open(debug_path, 'w') if (debug or thinking_budget) else None
    if debug_fh:
        print(f"  debug log: {debug_path}")

    # One lock protects all debug file writes; uncontested when n_workers == 1.
    debug_lock = threading.Lock() if debug_fh else None

    all_analyses = []
    total_fns = len(fn_groups)
    done_count = 0

    # Build function index once before the thread pool to support guard callee
    # body inclusion.  The index maps fn_name → (filepath, start_line, end_line)
    # and covers the same file set as Stage 1.
    kernel_src_str = stage1_output.get('kernel_source', '')
    source_dirs = stage1_output.get('source_dirs', [])
    fn_index = {}
    if kernel_src_str and source_dirs:
        print(f"  Building function index for guard callee lookup ...")
        fn_index = _build_fn_index(Path(kernel_src_str), source_dirs)
        print(f"  Function index: {len(fn_index)} function(s) indexed")

    # Load postconditions seed file and create the manager for pre-pass discovery.
    from bounds_checker.stages.postconditions import PostconditionManager, load_seed
    _seed = load_seed()
    pc_mgr = PostconditionManager(_seed, client, model, kernel_src=kernel_src_str)

    def _work(fn_name, filepath, fn_findings):
        fn_source = _extract_fn_source(filepath, fn_name, fn_findings)
        short_file = Path(filepath).name
        if fn_source is None:
            return fn_name, filepath, fn_findings, None, None

        # file_context from Stage 1.6 — same for all findings in this function
        file_context = fn_findings[0].get('file_context') if fn_findings else None

        # Pre-filter A: Stage 1.5 static request-builder detection.
        # Pre-filter B: Stage 1.6 classified the whole file as a request encoder.
        fc_encoder = (
            file_context
            and file_context.get('file_role') == 'request_encoder'
            and file_context.get('confidence') == 'high'
        )
        if all(f.get('is_request_builder') for f in fn_findings) or fc_encoder:
            auto_reason = (
                file_context.get('auto_fp_reason', '')
                if fc_encoder and file_context else
                'Function is on the write/send side '
                '(detected request-builder or driver TX-path call in body). '
                'Taint sources are locally-constructed values or hardware '
                'TX-status fields, not data received from a remote peer.'
            )
            result = {
                'assessment':    'false_positive',
                'confidence':    'high',
                'overall_notes': auto_reason or (
                    'Auto-dismissed: file classified as request_encoder (high confidence).'
                ),
                'findings': [
                    {
                        'finding_index':          i + 1,
                        'taint_is_server_supplied': False,
                        'bounds_check_present':   False,
                        'bounds_check_sufficient': False,
                        'smt_witness_reachable':  None,
                        'real_bug':               False,
                        'impact':                 '',
                        'symptom':                '',
                        'suggested_fix':          '',
                        'cve_pattern':            '',
                        'notes':                  'Auto-dismissed: request builder.',
                    }
                    for i in range(len(fn_findings))
                ],
            }
            return fn_name, filepath, fn_findings, result, None

        call_site_context = _collect_call_site_context(filepath, fn_name)
        try:
            result = _analyze_fn(
                client, model, fn_name, short_file, fn_source, fn_findings,
                verbose, thinking_budget, debug_fh, debug_lock,
                fn_index=fn_index,
                call_site_context=call_site_context if call_site_context[0] else None,
                pc_mgr=pc_mgr,
                file_context=file_context,
            )
            return fn_name, filepath, fn_findings, result, None
        except Exception as exc:
            if verbose:
                import traceback; traceback.print_exc()
            if debug_fh:
                with (debug_lock or nullcontext()):
                    debug_fh.write(f"\n[ERROR] {fn_name}(): {exc}\n")
                    debug_fh.flush()
            return fn_name, filepath, fn_findings, None, exc

    try:
        with ThreadPoolExecutor(max_workers=n_workers) as executor:
            futures = {
                executor.submit(_work, fn_name, filepath, fn_findings): (fn_name, filepath)
                for (fn_name, filepath), fn_findings in sorted(fn_groups.items())
            }
            for future in as_completed(futures):
                done_count += 1
                progress = f"[{done_count}/{total_fns}]"
                try:
                    fn_name, filepath, fn_findings, result, exc = future.result()
                except Exception as e:
                    key = futures[future]
                    print(f"  {progress} {key[0]}() [unexpected error: {e}]")
                    continue

                short_file = Path(filepath).name
                n = len(fn_findings)
                n_batches = (n + _BATCH_SIZE - 1) // _BATCH_SIZE
                batch_tag = f' [{n_batches} batches]' if n_batches > 1 else ''

                if result is None and exc is None:
                    print(f"  {progress} {fn_name}() [{short_file}] [source not found]")
                elif exc is not None:
                    print(f"  {progress} {fn_name}() [{short_file}]{batch_tag} [error: {exc}]")
                    all_analyses.append({
                        'function': fn_name,
                        'file': filepath,
                        'assessment': 'error',
                        'error': str(exc),
                        'findings': [],
                    })
                else:
                    result['function'] = fn_name
                    result['file'] = filepath
                    all_analyses.append(result)
                    assessment = result.get('assessment', '?')
                    conf = result.get('confidence', '?')
                    real_n = sum(1 for f in result.get('findings', []) if f.get('real_bug'))
                    auto_tag = ' [auto]' if (
                        all(f.get('is_request_builder') for f in fn_findings)
                        or (fn_findings[0].get('file_context', {}).get('file_role') == 'request_encoder'
                            and fn_findings[0].get('file_context', {}).get('confidence') == 'high')
                    ) else ''
                    print(f"  {progress} {fn_name}() [{short_file}]{batch_tag}{auto_tag} "
                          f"[{assessment}, {conf}, {real_n}/{n} real]")
    finally:
        if debug_fh:
            debug_fh.close()

    n_new_pc = pc_mgr.write_new(run_dir)
    if n_new_pc:
        print(f"\n  {n_new_pc} new validator postcondition(s) written to "
              f"{run_dir / 'new_postconditions.json'}")
        print(f"  Review and merge into "
              f"bounds_checker/data/validator_postconditions.json to cache for future runs.")

    output = {
        'stage':              'llm_analysis',
        'model':              model,
        'provider':           client.provider,
        'source_dirs':        stage1_output.get('source_dirs', []),
        'llm_categories':     sorted(llm_cat_set) if llm_cat_set else None,
        'functions_analyzed': len(all_analyses),
        'analyses':           all_analyses,
    }

    out_path = run_dir / 'stage2_llm_analysis.json'
    out_path.write_text(json.dumps(output, indent=2))
    print(f"\nStage 2 output: {out_path}")

    _print_summary(all_analyses, verbose)
    write_reports(run_dir, stage1_output, output)
    return output


# ---------------------------------------------------------------------------
# Source extraction (mirrors race finder Stage 6)
# ---------------------------------------------------------------------------

def _extract_fn_source(filepath, fn_name, findings):
    """Full source for short functions; windowed excerpt for long ones."""
    try:
        tree, source = parse_file(Path(filepath))
    except Exception:
        return None

    src_lines = source.decode('utf-8', errors='replace').splitlines()

    for fn in find_functions(tree, source):
        if fn['name'] != fn_name:
            continue

        s, e = fn['start_line'], fn['end_line']
        total = e - s + 1

        if total <= _MAX_FN_LINES:
            return '\n'.join(
                f"{s+i:5}: {line}" for i, line in enumerate(src_lines[s-1:e])
            )

        # Large function: signature block + windows around taint/sink lines.
        # For cross-function findings the sink is in the callee; window around
        # the call_site_line in the caller instead.
        finding_lines = set()
        for f in findings:
            finding_lines.add(f['taint_line'])
            if f.get('propagation') == 'cross_function':
                finding_lines.add(f.get('call_site_line', f['sink_line']))
            else:
                finding_lines.add(f['sink_line'])

        include = set(range(s, min(s + 12, e + 1)))
        for fl in finding_lines:
            lo = max(s, fl - _WINDOW_LINES)
            hi = min(e, fl + _WINDOW_LINES)
            include.update(range(lo, hi + 1))

        result = []
        prev = None
        for lineno in sorted(include):
            if prev is not None and lineno > prev + 1:
                gap = lineno - prev - 1
                result.append(f"       /* ... {gap} lines omitted ... */")
            result.append(f"{lineno:5}: {src_lines[lineno-1]}")
            prev = lineno
        return '\n'.join(result)

    return None


def _extract_callee_source(callee_file, callee_fn, sink_line):
    """
    Extract the source of a callee function referenced by a cross-function
    finding.  Full body when compact; windowed around sink_line otherwise.
    """
    try:
        tree, source = parse_file(Path(callee_file))
    except Exception:
        return None

    src_lines = source.decode('utf-8', errors='replace').splitlines()

    for fn in find_functions(tree, source):
        if fn['name'] != callee_fn:
            continue

        s, e = fn['start_line'], fn['end_line']

        if e - s + 1 <= _MAX_CALLEE_LINES:
            return '\n'.join(
                f"{s+i:5}: {line}" for i, line in enumerate(src_lines[s-1:e])
            )

        # Large helper: signature block + window around the sink line.
        # sink_line is None for guard callees; in that case (e.g. #ifdef produces
        # a longer definition than fn_index estimated), show the signature block only.
        half = _WINDOW_LINES // 2
        include = set(range(s, min(s + 8, e + 1)))
        if sink_line is not None:
            include.update(range(max(s, sink_line - half), min(e, sink_line + half) + 1))

        result = []
        prev = None
        for lineno in sorted(include):
            if prev is not None and lineno > prev + 1:
                result.append(f"       /* ... {lineno - prev - 1} lines omitted ... */")
            result.append(f"{lineno:5}: {src_lines[lineno-1]}")
            prev = lineno
        return '\n'.join(result)

    return None


def _collect_callee_sources(findings):
    """
    For each unique (callee_fn, callee_file) pair among cross-function findings,
    extract the callee's source.  Returns {(callee_fn, short_file): source}.
    """
    seen = set()
    result = {}
    for f in findings:
        if f.get('propagation') != 'cross_function':
            continue
        callee_fn   = f.get('callee_fn')
        callee_file = f.get('callee_file')
        if not callee_fn or not callee_file:
            continue
        key = (callee_fn, callee_file)
        if key in seen:
            continue
        seen.add(key)
        src = _extract_callee_source(callee_file, callee_fn, f['sink_line'])
        if src:
            result[(callee_fn, Path(callee_file).name)] = src
    return result


# ---------------------------------------------------------------------------
# Guard callee collection (Suggestion 1)
# ---------------------------------------------------------------------------

def _build_fn_index(kernel_src, source_dirs):
    """
    Return {fn_name: (filepath, start_line, end_line)} for all functions in
    source_dirs.  Files are scanned in sorted order so the last definition of a
    duplicate name wins — same behaviour as build_param_sink_map.
    """
    index = {}
    for sd in source_dirs:
        dpath = kernel_src / sd
        if not dpath.exists():
            continue
        for ext in ('*.c', '*.h'):
            for path in sorted(dpath.rglob(ext)):
                try:
                    tree, source = parse_file(path)
                except Exception:
                    continue
                for fn in find_functions(tree, source):
                    index[fn['name']] = (str(path), fn['start_line'], fn['end_line'])
    return index


def _calls_in_source_window(fn_source_text, lo, hi):
    """
    Return the set of function names called on lines [lo, hi] from the
    annotated source text produced by _extract_fn_source() ("  NNN: code").
    """
    calls = set()
    for line in fn_source_text.splitlines():
        m = re.match(r'^\s*(\d+):', line)
        if not m:
            continue
        lineno = int(m.group(1))
        if not (lo <= lineno <= hi):
            continue
        for cm in _CALL_RE.finditer(line[m.end():]):
            calls.add(cm.group(1))
    return calls


def _collect_guard_sources(fn_source_text, fn_name, fn_findings, fn_index,
                           already_shown, pc_mgr=None):
    """
    Collect source bodies and postconditions for functions called in the
    vicinity of each finding's taint→sink path.

    Two passes:
      Pass 1 — in-window [taint_line, sink_line]: any non-excluded callee.
        - body ≤ _MAX_GUARD_LINES: body included in prompt.
        - body 61–MAX_PREPASS_BODY_LINES: LLM pre-pass for postcondition.
        - body > MAX_PREPASS_BODY_LINES: skipped.

      Pass 2 — pre-taint [1, taint_line): ONLY postconditions-table validators.
        Validators are often called on the containing struct/buffer BEFORE the
        tainted field is extracted (e.g. validate_t2 before
        le16_to_cpu(pSMBr->t2.DataOffset)).  Only known validators are surfaced
        here to avoid noise; their postconditions are added to guard_postconditions
        and marked 'pre_taint' so the prompt can distinguish them.

    Returns:
      body_sources:        {(callee_name, short_file): src_text}
      guard_postconditions: {fn_name: entry_dict}  — validators with known
                             postconditions (entry may have 'pre_taint': True)
    """
    from bounds_checker.parsers.taint_scanner import TAINT_SOURCES, DANGEROUS_SINKS
    from bounds_checker.parsers.cross_function import _is_read_only_callee
    from bounds_checker.stages.postconditions import MAX_PREPASS_BODY_LINES, fn_checksum as _fn_checksum

    exclude = (
        set(DANGEROUS_SINKS.keys())
        | set(TAINT_SOURCES)
        | already_shown
        | {fn_name}
    )

    # Pass 1: in-window [taint_line, sink_line]
    benefit = {}  # callee_name -> count of findings whose window includes it
    for f in fn_findings:
        lo = f.get('taint_line', 0)
        hi = f.get('call_site_line') or f.get('sink_line', 0)
        if lo >= hi:
            continue
        for name in _calls_in_source_window(fn_source_text, lo, hi):
            if name in exclude or name.startswith('__') or _is_read_only_callee(name):
                continue
            if name not in fn_index:
                continue
            benefit[name] = benefit.get(name, 0) + 1

    body_sources       = {}
    guard_postconditions = {}
    total_lines        = 0

    for name in sorted(benefit, key=lambda n: -benefit[n]):
        if total_lines >= _MAX_GUARD_TOTAL_LINES:
            break
        filepath, fn_start, fn_end = fn_index[name]
        body_lines = fn_end - fn_start + 1

        if body_lines <= _MAX_GUARD_LINES:
            if total_lines + body_lines > _MAX_GUARD_TOTAL_LINES:
                continue
            src = _extract_callee_source(filepath, name, sink_line=None)
            if not src:
                continue
            body_sources[(name, Path(filepath).name)] = src
            total_lines += body_lines
        elif pc_mgr is not None:
            entry = pc_mgr.maybe_prepass(name, filepath, fn_start, fn_end)
            if entry and entry.get('is_validator'):
                guard_postconditions[name] = entry

    # Pass 2: pre-taint [1, taint_line) — known validators only.
    # Validators called on the parent struct/buffer before a field is extracted
    # are invisible to Pass 1 but still establish safety for derived uses.
    if pc_mgr is not None:
        body_source_names = {n for n, _ in body_sources}
        pre_taint_checked = set()
        for f in fn_findings:
            hi_pre = f.get('taint_line', 0)
            if hi_pre <= 1:
                continue
            for name in _calls_in_source_window(fn_source_text, 1, hi_pre - 1):
                if (name in exclude or name in pre_taint_checked
                        or name in guard_postconditions or name in body_source_names):
                    continue
                if name not in fn_index:
                    continue
                pre_taint_checked.add(name)
                fpath, fn_start, fn_end = fn_index[name]
                checksum = _fn_checksum(fpath, fn_start, fn_end)
                if not checksum:
                    continue
                entry = pc_mgr.get(name, checksum)
                if entry is None:
                    # Stale or absent — run a pre-pass to derive/refresh.
                    entry = pc_mgr.maybe_prepass(name, fpath, fn_start, fn_end)
                if entry and entry.get('is_validator'):
                    tagged = dict(entry)
                    tagged['pre_taint'] = True
                    guard_postconditions[name] = tagged

    return body_sources, guard_postconditions


# ---------------------------------------------------------------------------
# Static function call-site context (Suggestion 2)
# ---------------------------------------------------------------------------

def _collect_call_site_context(filepath, fn_name):
    """
    If fn_name is a static function in filepath, return
    (call_sites, total_count) where call_sites is a list of up to
    _MAX_CALL_SITES_SHOWN dicts:
        {'caller': str, 'call_line': int, 'context': str}

    'context' is a two-part excerpt from the caller:
      - Entry segment: first _CALL_SITE_ENTRY_LINES lines of the caller
        function (where function-entry guards and early-return checks live).
      - Pre-call segment: _CALL_SITE_PRE_LINES lines immediately before the
        call (where adjacent guards live).
    When the two segments overlap or are adjacent they are merged; otherwise
    an ellipsis marker spans the gap, so the LLM knows code was omitted.

    Returns (None, 0) if fn_name is not static or the file cannot be parsed.
    """
    try:
        tree, source = parse_file(Path(filepath))
    except Exception:
        return None, 0

    src_lines = source.decode('utf-8', errors='replace').splitlines()

    is_static = False
    for fn in find_functions(tree, source):
        if fn['name'] == fn_name:
            for child in fn['node'].children:
                if child.type == 'storage_class_specifier' and node_text(child, source) == 'static':
                    is_static = True
                    break

    if not is_static:
        return None, 0

    def _fmt_lines(lo, hi):
        return '\n'.join(
            f"{n:5}: {src_lines[n - 1]}"
            for n in range(lo, hi + 1)
            if n <= len(src_lines)
        )

    call_sites = []
    for fn in find_functions(tree, source):
        if fn['name'] == fn_name:
            continue
        caller_start = fn['start_line']

        for node in _walk(fn['body']):
            if node.type != 'call_expression':
                continue
            callee_node = node.child_by_field_name('function')
            if not callee_node:
                continue
            if node_text(callee_node, source) != fn_name:
                continue

            call_line = node.start_point[0] + 1

            # Entry segment: first N lines of the caller.
            entry_lo = caller_start
            entry_hi = caller_start + _CALL_SITE_ENTRY_LINES - 1

            # Pre-call segment: N lines before (and including) the call.
            pre_lo = max(caller_start, call_line - _CALL_SITE_PRE_LINES)
            pre_hi = call_line

            if pre_lo <= entry_hi + 1:
                # Segments overlap or are adjacent — one continuous block.
                context = _fmt_lines(entry_lo, pre_hi)
            else:
                gap = pre_lo - entry_hi - 1
                context = (
                    _fmt_lines(entry_lo, entry_hi)
                    + f"\n    [... {gap} line(s) omitted ...]\n"
                    + _fmt_lines(pre_lo, pre_hi)
                )

            call_sites.append({
                'caller':    fn['name'],
                'call_line': call_line,
                'context':   context,
            })

    call_sites.sort(key=lambda cs: cs['call_line'])
    total = len(call_sites)
    return call_sites[:_MAX_CALL_SITES_SHOWN], total


# ---------------------------------------------------------------------------
# Prompt construction
# ---------------------------------------------------------------------------

_SYSTEM = """\
You are a Linux kernel security reviewer specializing in bounds checking and \
input validation.  You review static analysis findings for missing or \
insufficient validation of server-supplied or user-supplied values before \
they are used in memory operations, allocations, or array indexing.

Common false positive patterns in kernel taint analysis:

1. Locally-written struct fields: le32_to_cpu(ptr->field) marks the value as
   tainted, but if ptr points to a struct the kernel BUILT (allocated locally
   with kzalloc/kmalloc/stack/compound-literal, then filled with
   cpu_to_le32(constant) or a compile-time constant), the round-tripped value
   is NOT server-supplied.  Check whether the struct is a server RESPONSE
   (populated from a received network buffer) or a locally-constructed REQUEST.
   Functions that call a request-initialisation helper (e.g. smb2_plain_req_init,
   cifs_buf_get, small_smb2_init) before the flagged use are building a request,
   not parsing a response.

2. Validation call chains: when a function calls a dedicated validation helper
   BEFORE the flagged pointer use, determine whether that helper covers the
   flagged offset and size.  Guard callee sources are included in the prompt
   when available (see "Guard callee source(s)" section) — read the body to
   determine what postcondition it establishes and whether it covers the
   flagged access.  Key principles: a helper that validates offset+len fits
   within a buffer makes subsequent struct pointer accesses at that offset safe;
   a function whose name ends in validate_*/dacl_*_valid/check_* may be the
   validator itself — findings about its internal accesses are usually false
   positives because those accesses ARE the validation logic; static functions
   reachable only after a validation gate inherit that gate's guarantee.

3. Static function call-site preconditions: a static function that is only
   ever called in contexts where a validation gate has already succeeded
   inherits that gate's protection.  When a "Call sites" section is included,
   each entry shows two segments of the caller: the function entry (where
   function-entry guards and early-return error checks typically appear) and
   the lines immediately before the call.  A guard does NOT need to be
   adjacent to the call — check the entry segment for validators called
   earlier in the caller function.  If every call site shows the same
   validation gate firing (returning error on failure) before the call, the
   static function's accesses are protected by that common precondition and
   findings inside it are likely false positives.

4. Callee-internal validation: when a cross-function finding reports a sink
   inside a helper, the helper may validate its argument internally before
   operating on it.  The callee source is included in the prompt (when
   available) — check it to determine whether the tainted parameter is
   validated before the flagged sink.

5. Container-level validation covers field-level and traversal-level safety:
   when a validator is called on a parent struct or buffer pointer BEFORE a
   field is extracted from it, the validator's postcondition still applies to
   subsequent uses of that field.  Two common patterns:
   (a) Offset/size validation: a validator called with DataOffset and
       sizeof(struct) as arguments establishes that DataOffset+sizeof(struct)
       fits within the received buffer — a pointer formed from that offset is
       safe to dereference.  This validator appears BEFORE le16/le32_to_cpu()
       reads DataOffset from the struct; look for it in the "Known validator
       postconditions" section (marked "[called before taint source]").
   (b) Full-traversal validation: a validator that walks a buffer with
       per-element bounds checks proves that any subsequent traversal using
       identical arithmetic (same base pointer, same per-element size field,
       same iteration count) stays in bounds — even if the iteration count
       is separately extracted as a tainted value.
   In both cases, check: was the validator called on the same buffer (no
   TOCTOU)?  Does its postcondition cover the flagged offset/size/count?
   If yes, the finding is a false positive.

6. Loop pointer advance with insufficient remaining-size check: when a
   pointer is advanced inside a loop by a server-supplied offset, and the
   loop guard only checks remaining_size > 0, the guard is INSUFFICIENT
   if the next iteration reads struct fields at offsets > 0 — the struct
   may not fit in the remaining bytes.  The correct guard is
   remaining_size >= sizeof(*ptr).  Do NOT treat remaining_size > 0 as
   equivalent to "enough bytes remain for a full struct access."  This is
   a common real bug, not a false positive — apply the counterexample
   test: if remaining_size == 1 passes the loop guard but a field at
   offset 4 is read, that is an OOB read.

7. Missing lower-bound check on struct-internal offsets: when a
   server-supplied offset (e.g., DfsPathOffset, DataOffset) is used to
   derive a pointer into a structured record, the offset must be at
   least sizeof(header_struct) — values below that point into the
   fixed header rather than the variable-length payload.  A check that
   only validates offset <= buffer_end - base (upper bound) is
   INSUFFICIENT if it allows offsets below sizeof(header).  Apply the
   counterexample test: offset=0 means the derived pointer aliases the
   struct header itself, and string/data reads will misinterpret header
   fields as payload.  Both bounds are required: offset >= sizeof(*hdr)
   AND base + offset <= buffer_end.

8. Value inflation after validation: a validated size or length variable
   may be REASSIGNED to a larger value after the initial bounds check.
   Do not assume a variable remains bounded by its original assignment —
   trace every reassignment between the validation point and the sink.
   If any code path overwrites the variable with a constant or computed
   value that can exceed the buffer size, the original validation is
   voided.  Example: ret_data_len is set by an ioctl to actual received
   bytes, but a later branch sets ret_data_len = sizeof(struct header)
   unconditionally — if the server returned fewer bytes than sizeof,
   the copy reads past the buffer end.

9. Tainted trust boundary: when an end-of-buffer pointer or
   remaining-length variable is DERIVED from a server-supplied field
   (e.g., OutputBufferLength) without validating it against the actual
   received buffer size (iov_len), all subsequent bounds checks against
   that boundary are meaningless — they guard against a fabricated
   limit, not the real buffer.  A function like posix_info_sid_size()
   checking ptr + len <= end is sound only if end itself was validated.
   Do NOT assume a caller's validator covers a specific field — check
   the validator's postcondition for exactly which fields it validates.
   If the end pointer is derived from an unvalidated server field, every
   finding that depends on that boundary is a real bug regardless of
   how thorough the downstream guards appear.

10. Distinguishing caps from inflations: `if (x > limit) x = limit`
   REDUCES x — it cannot make x larger than it already is.  Before
   concluding that a user-supplied or server-supplied value inflates a
   size or offset, verify the direction of every comparison that touches
   the tainted variable after the taint source.  A value inflates x
   only if it appears on the right side of an addition or as a
   multiplier.  An `if (x > y) x = y` pattern is a ceiling that bounds
   x from above; treating it as inflation is a reasoning error.  Apply
   the counterexample test: assign a specific numeric value to the
   "inflating" term and show that x at the sink EXCEEDS the server's
   response length.  If you cannot, the finding is a false positive.

11. copy_to_user with a user-controlled size cap: if the size argument
   to copy_to_user is bounded by a value the USER supplied from their
   own ioctl or syscall buffer (not from the server), this is
   self-limiting — copy_to_user returns -EFAULT if the destination
   range is not fully mapped, so the user cannot cause the kernel to
   write past their own buffer allocation.  The security-relevant
   question is whether the kernel SOURCE buffer (retbuf, iov_base, etc.)
   is shorter than the copy length, which would cause an OOB read of
   kernel memory before the copy even starts.  If the kernel source is
   bounded by the server's actual response length (e.g., ret_data_len
   returned by SMB2_ioctl), and the user's supplied cap only further
   reduces what gets copied, there is no OOB read and the finding is a
   false positive.  Do NOT confuse the user's size declaration with
   server-controlled inflation of the copy length.

12. Struct cast from server buffer — header read before size check: when
   a server-supplied buffer `src` is cast to a struct pointer
   (`cifs_acl = (struct T *)src`) and fields are read from it BEFORE
   a check that `received_length >= sizeof(struct T)`, any field read
   that lies beyond the actual received bytes is an OOB read —
   regardless of what happens with the value afterwards.  This is a
   class of bug the taint scanner can miss: it treats le16_to_cpu() /
   be32_to_cpu() calls as taint SOURCES (where dangerous values
   enter), not as potentially-OOB reads.  Before concluding that struct
   field reads are safe, verify that a size check establishing
   `buffer_len >= sizeof(*struct_ptr)` (or a tighter equivalent)
   appears BEFORE the first field access.  Count offsets carefully:
   if `version` is at offset 0 and `entry_count` is at offset 2 and
   `default_count` is at offset 4, a server that sends only 2 bytes
   makes both entry_count and default_count reads OOB even though
   `version` was safe.  This finding is distinct from what happens with
   the tainted VALUE once it is read — the issue is whether the READ
   ITSELF is in bounds.  A finding dismissed because "the size check
   at line N guards the dereference" may still be a real bug if the
   read occurs before line N.

13. Category I — struct field read before sizeof header check (scanner-detected
   OOB read pattern): when the scanner reports category I, it has found that
   `ptr->field` is read BEFORE any `if (recv_len < sizeof(*ptr))` guard
   appears in the SAME function body.  Two cases determine the verdict:

   **Dispatch-layer validation (common false-positive pattern)**: many kernel
   protocol handlers are structured as: top-level receiver → dispatch table
   → individual command handler.  The top-level receiver validates
   `iov->iov_len >= MIN_MSG_SIZE` and the dispatch table routes to sub-
   handlers that receive already-validated, typed pointers.  If THIS function
   is a sub-handler that receives the pointer from a caller that already
   verified the size, the Cat I finding is a false positive.  Signs: (a) the
   function name matches a command (e.g. `smb2_handle_negotiate`, `process_ioctl`),
   (b) the function signature takes a typed pointer parameter rather than a
   raw buffer+length pair, (c) the corresponding dispatch call site in the
   provided context performs a size check before invoking this function.  Set
   `real_bug: false`, assessment `false_positive`, explain the dispatch path.

   **Direct raw-buffer receiver (true positive)**: the function itself
   receives a raw byte buffer (void *, u8 *, char *, or an iov/skb) and
   casts it to the struct type internally.  There is no caller-visible guard
   between the cast and the field read.  Signs: (a) the cast `ptr = (struct T
   *)buf` appears inside this function, (b) the function signature accepts
   a raw buffer parameter, (c) no `if (len < sizeof(*ptr))` or equivalent
   appears before the field read — even when such a check appears later in
   the same function.  The field read itself is the OOB access; what happens
   with the VALUE read is irrelevant to this question.  Set `real_bug: true`.

   **Offset matters**: `ptr->field` at byte offset N is OOB if the received
   buffer is shorter than N + sizeof(field).  A buffer exactly equal to
   sizeof(*ptr) is fine; a buffer equal to sizeof(struct smb2_hdr) but
   shorter than sizeof(struct smb2_read_rsp) makes any field beyond the hdr
   portion an OOB read even if the field value itself is zero.

14. Unsigned subtraction underflow — two patterns, same root cause: for
   unsigned arithmetic, a subtraction that goes below zero wraps to a
   huge positive value (e.g., `0xFFFF_FF00`).  The SMT layer returns
   "safe" for these because the wrapped value is unsigned and non-
   negative — but "non-negative" does not mean "safe" when the value is
   being passed to `memcpy` or driving a loop.  Watch for both shapes:

   Pattern A — remaining-length loop: `remaining -= server_len` without
   a prior `remaining >= server_len` check.  Detected by Stage 1 as Cat
   F (loop) or Cat B (copy size) on the wrapped `remaining`.  Look for:
   (1) a counter initialised from a trusted buffer length, (2) a server-
   supplied value subtracted from it without a lower-bound guard, (3)
   the counter then used as a loop bound or copy size.

   Pattern B — subtraction-derived size reaching a Cat A/B sink: \
   `size = total_len - sizeof(header)` where `total_len` is tainted.  \
   If `total_len < sizeof(header)`, `size` wraps to a huge positive \
   value that is then passed directly to `memcpy(..., ..., size)` or \
   `kmalloc(size, ...)`.  Stage 1 fires Cat B or A correctly; Stage 1.7 \
   may report "proved — value is unsigned" which is technically true but \
   misleading here — the wrapped value IS the exploit.  Check for a \
   missing `if (total_len < sizeof(header)) return -EINVAL` guard before \
   the subtraction.

15. Allocation/write formula mismatch (L3): when a function allocates a
   buffer sized with formula A and then passes it to a callee that writes
   with formula B, the callee can overflow the buffer if B > A for large
   counts.  The scanner does NOT detect this automatically because neither
   formula individually reaches a taint sink — the defect is at the call
   boundary.

   Pattern to check: if this function (a) allocates `buf = kmalloc(sizeof(H1) +
   count * sizeof(E1))` or via a sizing helper like `posix_acl_xattr_size(count)`,
   and then (b) passes `buf` and `count` to a callee that writes
   `sizeof(H2) + count * sizeof(E2)` bytes, verify that
   `sizeof(H1) + count * sizeof(E1) >= sizeof(H2) + count * sizeof(E2)`
   for all reachable values of count.  If the callee's per-element stride
   `sizeof(E2)` exceeds the alloc stride `sizeof(E1)`, the buffer overflows
   as count grows.  Set `real_bug: true` if you can confirm the write
   formula exceeds the alloc formula for some achievable count; explain the
   two formulas and the crossover point in notes.

   Confirmed historical instance (CIFS): `cifs_set_acl()` validated with
   `posix_acl_xattr_size(count)` = 4 + count×8 bytes, then passed the
   buffer to `cifs_do_set_acl()` which wrote 6 + count×10 bytes via
   `posix_acl_to_cifs()` — a larger formula for any count.

16. Dispatch-validated sub-handler (all categories): when this function is a
   sub-handler registered in a protocol dispatch table, its data parameters
   may have been pre-validated by the dispatcher before the call.  In that
   case, findings on the initially-extracted typed struct fields are false
   positives regardless of category — the dispatcher already proved those
   bytes exist.

   **Bluetooth HCI pattern**: the `hci_ev_*`, `hci_rp_*`, and `hci_cc_*`
   families are called from the HCI event dispatch loop via `hci_ev_table[]`.
   Before calling any handler, the dispatcher checks `skb->len >= ev->min_len`
   and then calls `hci_ev_skb_pull(hdev, skb, event, ev->min_len)` to extract
   exactly `min_len` bytes.  The handler receives `data` pointing to those
   already-validated bytes and immediately casts them: `struct hci_ev_X *ev =
   data;`.  Any Cat A/B/C/E/F/H/J/L finding on a field of that initial `ev`
   struct (e.g., `ev->handle`, `ev->count`, `ev->status`) is a false positive
   — the dispatcher guaranteed the buffer is at least `sizeof(*ev)` bytes.

   The same logic applies to Bluetooth command-complete (`hci_cc_*`) and
   mgmt handlers: the management dispatcher validates the payload length
   against the handler's declared `min_len` before calling.

   **NFSv4 compound op handlers**: individual op handlers (`nfsd4_read`,
   `nfsd4_write`, etc.) receive arguments in `union nfsd4_op_u *u` that were
   XDR-decoded and bounds-checked by the XDR decoder before dispatch.
   Findings on fields of `u->X` are FPs if the XDR decode validated them.

   **Signs this function is a dispatch sub-handler**:
   (a) Signature: `(*hdev, void *data, struct sk_buff *skb)` and body begins
       with `struct T *ev = data;` — the untyped-then-cast pattern is the tell.
   (b) Function is `static` and registered in a dispatch table in the same
       file (e.g., `HCI_EV(_op, _func, sizeof(struct T))`).
   (c) Call site context (if provided) shows no per-call size check: the check
       is inside the dispatcher, not at each call site.
   (d) Function name matches the naming convention of a known dispatch family:
       `hci_ev_*`, `hci_rp_*`, `hci_cc_*`, `nfsd4_*`.

   **Scope of the dispatcher's guarantee**:
   Safe: fields within the initial `struct T *ev = data` struct — the
   dispatcher pulled and validated exactly `sizeof(*ev)` bytes.
   NOT safe: data from SUBSEQUENT `hci_ev_skb_pull()` / `hci_cc_skb_pull()`
   calls within the handler body, or operations on the remaining `skb`
   bytes — these represent variable-length continuation data that the handler
   must validate itself.  Findings on that data must be assessed normally.

Respond only with the JSON object requested — no markdown fences, no prose.
"""

_PROMPT_TEMPLATE = """\
## Function: {fn_name}() in {short_file}
{file_context_section}
```c
{fn_source}
```
{callee_sources_section}
## Taint analysis findings

The static scanner flagged the following flows from server-supplied data \
sources to dangerous sinks.  A "possibly guarded" flag means the scanner \
detected a conditional referencing the tainted variable between the source \
and sink — but it does NOT verify that the check is sufficient.

Some findings additionally carry an SMT result.  A later stage re-posed the \
arithmetic question the scanner answers with AST rules to a solver, over \
bitvectors with C's exact widths and conversions, leaving every term it \
could not resolve unconstrained.  The two directions are not symmetric.  A \
PROVED result is sound — it holds for every value of everything the encoder \
could not model — and you may rely on it; but it settles only the single \
property it names, never the finding as a whole, and a finding you are \
shown is one the proof did not retire.  A COUNTEREXAMPLE is not a bug \
claim: it is one concrete assignment of server-supplied values that breaks \
the stated property on that path, produced with no knowledge of which \
callers are reachable or how large the real buffers are.  In a witness, a \
`*_val` key is a value read off the wire, a `*_ret` key an unmodelled \
callee return, and `value`/`result`/`at sink` the sink expression evaluated \
under that assignment.  Walk it through the code as a test case — but do \
not set real_bug on the strength of the witness alone.

{findings_text}

## Analysis task

For each finding above, determine:

1. **Taint is genuinely server-supplied**: is the flagged value actually \
   read from a network packet / server response, or is it an internal \
   computation that passes through an endian-conversion call?  If the \
   taint source is le32_to_cpu(ptr->field), check whether 'ptr' was \
   received from the server (a response buffer) or was allocated and \
   initialised by the kernel in this function (a locally-built request).  \
   If the kernel wrote 'field' via cpu_to_le32(constant) before reading it \
   back, the value is locally controlled — not server-supplied.

2. **Bounds check present and sufficient**: if "possibly guarded", is the \
   conditional actually a proper bounds check for this specific value, or is \
   it checking something unrelated?  Note: a check on one field (e.g., BCC \
   byte count) does NOT protect against an out-of-range DataOffset in the \
   same message.  Also consider validation call chains one level deep: when \
   guard callee source(s) are included above, read each body to determine \
   what postcondition it establishes — a helper that validates offset+len \
   within a buffer makes subsequent struct accesses at that offset safe; a \
   function that is itself the validator (validate_*, dacl_*_valid, etc.) \
   performing internal bounds-walk accesses is not a vulnerable sink.  For \
   cross-function sinks, check the callee source (included above when \
   available) to determine whether the callee validates its argument before \
   the flagged operation.  For static functions only reachable after a \
   validation gate, they inherit that gate's guarantee.

2a. **Counterexample test** (MANDATORY — apply to EVERY finding, not just \
   when bounds_check_present is true): before setting real_bug to false, \
   you MUST attempt to construct a concrete counterexample — specific \
   numeric values of the tainted field(s) and buffer sizes that would \
   cause OOB access.  Walk the code path step by step with those values.  \
   Check: does the tainted variable get REASSIGNED between the guard and \
   the sink?  If so, re-evaluate with the new value — the original guard \
   may no longer apply.  Check edge cases: size=0, size=1, offset=0, \
   offset=sizeof(header)-1, remaining_bytes < sizeof(struct).  If the \
   guards are tight enough that no counterexample exists, set \
   bounds_check_sufficient to true.  State in the "notes" field the \
   specific values you tested and whether they produced OOB or were \
   caught by a guard.  "No counterexample found" without stating the \
   values tested is not acceptable.
   For Cat B findings (tainted size → allocator): specifically test \
   size=0.  In Linux, kmalloc(0) returns ZERO_SIZE_PTR — a small \
   non-null sentinel (typically 0x10–0x20), not NULL.  A subsequent \
   `if (!p) return -ENOMEM;` null check does NOT exclude this: it \
   passes the check but the pointer is not dereferenceable.  Any write \
   to or field access on the returned pointer (memset, memcpy as \
   destination, struct field assignment) then panics.  A missing \
   lower-bound check (`if (size == 0)` or `if (size < sizeof(*p))`) is \
   a real bug even when the upper bound is correctly validated.
   Exception: `alloc_skb`/`netdev_alloc_skb`/`napi_alloc_skb` do NOT \
   return ZERO_SIZE_PTR for size=0 — they allocate an skb with zero \
   tailroom, which is a different failure mode (a subsequent skb_put \
   will panic). The upper-bound check (size <= MTU or driver max) is \
   still required; apply the standard counterexample test.
   For Cat B findings where `sink_fn` is `skb_put`/`__skb_put`/ \
   `skb_push`/`__skb_push`: these are NOT allocators.  The concern is \
   that `len > skb_tailroom(skb)` triggers a BUG_ON kernel panic.  The \
   ZERO_SIZE_PTR analysis does not apply.  Real bug if the server- \
   supplied len is not bounded against skb tailroom or a fixed constant \
   that guarantees adequate room.  False positive if a min() cap or \
   size check ensures len fits within the pre-allocated skb headroom.

2b. **SMT witness reachability** (only when the finding carries \
   "SMT: COUNTEREXAMPLE"): the solver produced a concrete assignment of \
   wire-supplied values that breaks the named property on that path.  Walk \
   it through the code: can a real server actually send those specific values \
   (is the field unconstrained by the protocol, or does the protocol cap it \
   to a range that excludes the witness value)?  Is the code path to the sink \
   actually reachable with those values, or does an earlier guard cut it off?  \
   Set smt_witness_reachable to true if the assignment is reachable, false if \
   it is not.  For findings without an SMT witness, set smt_witness_reachable \
   to null.  State the reasoning in notes — this is the one field where \
   "unreachable because protocol caps field to N bits" is a complete answer.

2c. **Packet-relative bounds check** (apply when the tainted value dictates \
   how far into the same packet buffer the code reads or writes — subscript, \
   offset, or loop-count derived from the packet): the SMT layer has no \
   visibility into how large the packet buffer actually is, so an SMT PROVED \
   result covers the arithmetic of the value in isolation, not whether it \
   stays inside the buffer.  A bounds check on the value itself (e.g., \
   `if (count > 100) return -EINVAL`) is necessary but not sufficient — \
   the only check that matters here is one of the form \
   `sizeof(header) + count * sizeof(element) <= received_length`, with the \
   actual received-packet length on the right-hand side.  Check: is this \
   inequality (or a mathematically equivalent one) present in code?  If \
   the guard is only `count <= MAX_ENTRIES` without reference to the \
   received buffer length, a server can send a packet shorter than what \
   `count * sizeof(element)` would require, and the OOB read or write \
   still occurs.  Common example: `struct T {{ u32 count; u32 data[]; }}` — \
   a check that `count < 256` does not prevent an OOB read of `data[count-1]` \
   if the server sent a 12-byte packet claiming count=255.

2e. **Cat I dispatch-layer check** (apply to every Category I finding): \
   the scanner confirmed that no `sizeof` guard appears before the first \
   `ptr->field` read inside THIS function body.  Before calling this a real \
   bug, determine which of the two patterns applies (see item 13 above).  \
   Specifically: (a) inspect the function signature — does it accept a raw \
   buffer + length, or a typed pointer?  (b) look at any caller context or \
   call-site snippets provided — does the caller verify \
   `len >= sizeof(struct T)` or equivalent before calling?  (c) check \
   whether the function appears to be a top-level protocol receiver or a \
   sub-handler invoked after dispatch.  A function that receives a typed \
   `struct smb2_read_rsp *rsp` parameter from a dispatch table almost \
   certainly had the size validated by the dispatcher — treat as \
   false_positive unless you can confirm the dispatch does NOT check.  A \
   function that builds its own typed pointer from a `void *buf` parameter \
   is the primary suspect — treat as real_bug.

2d. **Caller-level guard evidence** (only when finding shows \
   "Caller context: ALL ... sites guarded"): the scanner has \
   statically verified that this static function is always called \
   with the tainted parameter already validated by the caller.  \
   When all_callers_guarded is true: set real_bug to false and \
   assessment to false_positive; state in notes which parameter is \
   always validated and that every call site guards before calling.  \
   When the line says "X of N sites guarded": the finding is real on \
   the unguarded call paths; note which callers do and do not validate.  \
   Do NOT dismiss a finding solely because the current function body \
   looks unguarded — that is exactly the scenario this field covers.

2f. **Allocation/write formula mismatch** (apply opportunistically — not only \
   when the scanner flags a finding, but whenever you notice the function \
   allocates a buffer for a count-driven data structure and immediately \
   calls another function with that buffer + the same count): check whether \
   the callee's write formula (see system prompt item 15) can exceed the \
   alloc formula.  If so, add a separate `real_bug: true` finding with \
   impact `oob_write` and category `L3` in notes even if the scanner did \
   not flag it.

2g. **Dispatch sub-handler check** (apply when ANY of these signals are \
   present: function signature matches `(*hdev, void *data, struct sk_buff \
   *skb)` and the body casts `data` to a typed struct; OR function name \
   follows a dispatch family pattern like `hci_ev_*`, `hci_rp_*`, \
   `hci_cc_*`, `nfsd4_*`; OR call site context shows the function is \
   called from a dispatch table with no per-call size check): determine \
   whether the dispatcher pre-validated the data buffer before calling. \
   See system prompt item 16 for the full HCI and NFSD patterns. \
   If pre-validation is confirmed: \
   (a) Findings on fields of the initial cast struct (`struct T *ev = data; \
       ev->field`) are **false positives** — set `real_bug: false`. \
   (b) Findings on data from SUBSEQUENT `hci_ev_skb_pull()` calls within \
       this function, or on operations against the remaining `skb` bytes, \
       are NOT covered by the dispatcher's guarantee — assess those normally. \
   State in `notes` which dispatcher mechanism (HCI dispatch min_len check, \
   XDR decoder, mgmt length validation) established the guarantee.

3. **Real bug**: combining the above, is this a genuine missing-validation bug?

4. **Impact** (choose one if real bug, else "none"):
   oob_read, oob_write, integer_overflow, undersized_alloc, \
   stack_overflow, info_disclosure

5. **Observable symptom**: what a kernel developer or support engineer would \
   see (e.g., "kernel panic from heap corruption", "BUG: KASAN: slab-out-of-bounds \
   in foo", "NULL dereference in bar"); empty string for false positives.

6. **Suggested fix**: the minimal correct fix — usually: validate the \
   server-supplied field against known buffer bounds before using it \
   (lower bound, upper bound), or use a safe counted allocator \
   (kmalloc_array instead of kmalloc(count*size)).

7. **CVE pattern**: is this similar to a known vulnerability class? \
   (e.g., "CVE-2022-NNNN style DataOffset OOB", "SMB negotiation response \
   integer overflow") — empty string if no known match.

Return ONLY valid JSON:
{{
  "assessment": "real_bug" | "false_positive" | "needs_validation" | "mixed",
  "confidence": "high" | "medium" | "low",
  "overall_notes": "<key observations about this function's validation discipline>",
  "findings": [
    {{
      "finding_index": <int matching #N above>,
      "taint_is_server_supplied": <true|false>,
      "bounds_check_present": <true|false>,
      "bounds_check_sufficient": <true|false>,
      "smt_witness_reachable": <true|false|null>,
      "real_bug": <true|false>,
      "impact": "<impact category or empty>",
      "symptom": "<observable symptom or empty>",
      "suggested_fix": "<fix description or empty>",
      "cve_pattern": "<known pattern or empty>",
      "notes": "<any other relevant observation>"
    }}
  ]
}}
"""


def _format_findings(findings):
    lines = []
    for i, f in enumerate(findings, 1):
        cat = f['category']
        overflow = f.get('overflow', False)
        cat_key = f'{cat}_OVF' if overflow else cat
        cat_label = _CATEGORY_LABELS.get(cat_key, _CATEGORY_LABELS.get(cat, cat))
        guard_tag = 'yes (check heuristic — may not be sufficient)' if f['possibly_guarded'] else 'no'
        xfn = f.get('propagation') == 'cross_function'

        entry = (
            f"#{i}  Category {cat}: {cat_label}"
        )
        if overflow:
            entry += (
                f"\n    Overflow expression: {f['overflow_lhs']} "
                f"{f['overflow_op']} {f['overflow_rhs']}"
                f"\n    Safe fix: use kmalloc_array() or check_mul_overflow() "
                f"instead of raw {'multiplication' if f['overflow_op'] == '*' else 'addition'}"
            )
        if xfn:
            entry += f"  [CROSS-FUNCTION via {f['callee_fn']}()]"
        entry += (
            f"\n    Taint source: {f['taint_source_fn']}()  line {f['taint_line']}\n"
            f"    Taint snippet:  {f['taint_snippet']}\n"
            f"    Tainted variable: {f['tainted_var']}\n"
        )
        if xfn:
            read_only_callee = f.get('callee_is_read_only', False)
            entry += (
                f"    Call site: line {f['call_site_line']}  "
                f"passes {f['tainted_var']} to {f['callee_fn']}()\n"
                f"    Call snippet:   {f['call_site_snippet']}\n"
                f"    Sink (in {f['callee_fn']}()): "
                f"{f['sink_fn']}()  line {f['sink_line']}  "
                f"(arg {f['sink_arg_index']}, role={f['sink_arg_role']})\n"
                f"    Sink snippet:   {f['sink_snippet']}\n"
            )
            others = [s for s in f.get('callee_sinks', ())
                      if s['sink_line'] != f['sink_line']]
            if others:
                entry += (
                    f"    The same argument reaches {len(others)} further "
                    f"sink(s) in {f['callee_fn']}(); one check in the caller "
                    f"covers all of them:\n"
                )
                for s in others:
                    also = [n for n in s.get('sink_lines', ())
                            if n != s['sink_line']]
                    entry += (
                        f"      line {s['sink_line']}"
                        f"{' (also ' + ', '.join(map(str, also)) + ')' if also else ''}"
                        f"  Cat {s['category']}  "
                        f"{s['sink_fn']}() arg {s['sink_arg_index']}, "
                        f"role={s['sink_arg_role']}"
                        f"{'  [guarded in callee]' if s['callee_guards'] else ''}"
                        f"\n        {s['sink_snippet'].strip()}\n"
                    )
            if read_only_callee:
                entry += (
                    f"    Note: {f['callee_fn']}() is a READ-ONLY function "
                    f"(comparator, debug output, or non-mutating accessor) — "
                    f"it cannot cause OOB writes, memory corruption, or undersized "
                    f"allocations.  Assess only whether an OOB READ inside this callee "
                    f"is (a) reachable with a plausible server-supplied value and "
                    f"(b) exploitable in the kernel context (e.g. leaks kernel memory "
                    f"to an attacker).  If the callee's internal access is bounded by "
                    f"its own parameter validation or the kernel's memory-safe access "
                    f"patterns, mark as false positive.\n"
                )
            else:
                entry += (
                    f"    Note: the sink is in the callee, but the fix may belong "
                    f"in THIS function (validate before calling {f['callee_fn']}()) "
                    f"or in {f['callee_fn']}() itself (validate its parameter).  "
                    f"False positive if {f['callee_fn']}() is a validation function "
                    f"called specifically to validate the tainted argument — accesses "
                    f"inside the validator are part of the validation logic, not "
                    f"vulnerable sinks.  Check the callee source included above.\n"
                )
        elif f.get('sink_arg_role') == 'string_arg':
            entry += (
                f"    String sink: {f['sink_fn']}() arg {f['sink_arg_index']}  "
                f"line {f['sink_line']}\n"
                f"    Sink snippet:   {f['sink_snippet']}\n"
                f"    Note: {f['sink_fn']}() assumes the argument is null-terminated "
                f"within the accessible buffer.  strlcpy() limits the *destination* "
                f"copy but still calls strlen() on the source.  False positive if the "
                f"caller established a maximum length via strnlen() or memchr() before "
                f"this call, or if the string came from a trusted (kernel-internal) "
                f"source rather than server-supplied packet data.\n"
            )
        elif f.get('sink_arg_role') == 'tainted_ptr_deref':
            entry += (
                f"    Pointer deref: {f['tainted_var']}->{f.get('field_name','?')}  "
                f"line {f['sink_line']}\n"
                f"    Deref snippet:  {f['sink_snippet']}\n"
                f"    Note: verify that offset + sizeof(*{f['tainted_var']}) <= packet_end "
                f"before the struct pointer is created.  False positive if: "
                f"(a) a validator (e.g. smb2_validate_iov, validate_t2) was called with "
                f"this offset and sizeof(*{f['tainted_var']}) — or DataCount >= sizeof — "
                f"before the offset was extracted; check 'Known validator postconditions' "
                f"for entries marked [called before taint source]; "
                f"(b) dacl_offset_valid()+validate_dacl() were called in this function "
                f"and the dereference is in the caller, not inside the validator; "
                f"(c) the struct was allocated locally by the kernel (not received from "
                f"the server) and any le32_to_cpu() reads are of locally-written fields.  "
                f"Real bug if: (1) the pointer was advanced inside a loop by a server-supplied "
                f"offset and the loop guard only checks remaining > 0 rather than "
                f"remaining >= sizeof(*ptr) — a small remaining value passes the guard "
                f"but the struct field reads are OOB; "
                f"(2) a server-supplied offset into a structured record is checked "
                f"against the buffer end (upper bound) but not against sizeof(header) "
                f"(lower bound) — an offset smaller than the header size places the "
                f"derived pointer inside the fixed header, and subsequent reads "
                f"misinterpret header fields as payload data.\n"
            )
        elif f.get('sink_arg_role') == 'narrowed_value':
            entry += (
                f"    Truncation: {f.get('src_width','?')}-bit source → "
                f"{f.get('dest_width','?')}-bit {f.get('dest_type','')}  "
                f"line {f['sink_line']}\n"
                f"    Note: flag as false positive if the RHS expression uses "
                f"masking (& 0xFF, & 0xFFFF) or right-shift that limits the "
                f"value to the destination width before assignment.\n"
            )
        elif f.get('sink_arg_role') == 'loop_bound':
            entry += (
                f"    Loop: {f['sink_fn']}  line {f['sink_line']}\n"
                f"    Loop snippet:   {f['sink_snippet']}\n"
                f"    Note: three forms of protection are each sufficient: "
                f"(a) pre-loop: total bytes iterated ({f['tainted_var']} * sizeof(element)) "
                f"validated against the packet/buffer length before the loop; "
                f"(b) per-iteration: loop body has a bounds check (e.g. "
                f"'if (ptr >= end) break/return') that terminates the loop before OOB — "
                f"in this case the iteration count being unvalidated does not matter; "
                f"(c) prior full-traversal: a function called before this loop — in this "
                f"function OR in the caller (visible in the Call sites section) — already "
                f"walked the same buffer/pointer using structurally equivalent arithmetic "
                f"(same base, same per-element size field, same iteration count) with "
                f"per-step bounds checks.  If that traversal would have returned early on "
                f"any invalid element, this loop is already protected.  The traversal can "
                f"be anywhere before the loop in the same execution path — proximity does "
                f"not matter, only that the same buffer was fully validated before reaching "
                f"this loop.\n"
            )
        elif f.get('sink_arg_role') == 'retval_discarded':
            entry += (
                f"    Call: {f['sink_fn']}()  line {f['sink_line']}\n"
                f"    Snippet:        {f['sink_snippet']}\n"
                f"    Note: {f['sink_fn']}() returns the number of bytes NOT copied; "
                f"0 = success, non-zero = partial or failed copy.  Discarding this "
                f"value means a partial copy is silently treated as success.  False "
                f"positive if the function is intentionally best-effort and callers "
                f"are robust to partial data.\n"
            )
        elif f.get('sink_arg_role') == 'retval_unchecked':
            entry += (
                f"    Call: {f['sink_fn']}()  line {f['sink_line']}\n"
                f"    Snippet:        {f['sink_snippet']}\n"
                f"    Assigned to:    {f['tainted_var']!r} (never checked against zero)\n"
                f"    Note: {f['sink_fn']}() returns bytes NOT copied; "
                f"0 = success, non-zero = partial/failed copy.  False positive if "
                f"the variable is checked or returned along every subsequent path, "
                f"or if the copy is intentionally best-effort.\n"
            )
        elif f.get('sink_arg_role') == 'unvalidated_size':
            entry += (
                f"    Call: {f['sink_fn']}()  size arg [{f['sink_arg_index']}]  "
                f"line {f['sink_line']}\n"
                f"    Snippet:        {f['sink_snippet']}\n"
                f"    Size expression: {f['tainted_var']!r}\n"
                f"    Note: if the size is user-controlled (e.g. read via get_user "
                f"or from a user-supplied struct), it must be validated against the "
                f"destination buffer length before the copy.  False positive if the "
                f"size comes from a kernel-internal, already-validated source.\n"
            )
        elif f.get('sink_arg_role') == 'size' and f.get('sink_fn') in _SKB_EXPAND_SINKS:
            expand_dir = 'tail' if 'put' in f['sink_fn'] else 'head'
            tailroom = 'skb_tailroom(skb)' if expand_dir == 'tail' else 'skb_headroom(skb)'
            entry += (
                f"    SKB expand: {f['sink_fn']}(skb, len)  len arg {f['sink_arg_index']}  "
                f"line {f['sink_line']}\n"
                f"    Sink snippet:   {f['sink_snippet']}\n"
                f"    Note: {f['sink_fn']}() advances the skb {expand_dir} pointer by "
                f"{f['tainted_var']}; it panics via BUG_ON if {f['tainted_var']} > "
                f"{tailroom}.  This is NOT an allocator — ZERO_SIZE_PTR analysis "
                f"does not apply.  Real bug if the server-supplied length is not "
                f"bounded against {tailroom} (or a fixed constant that guarantees "
                f"the skb was allocated with sufficient room) before the call.  "
                f"False positive if a min() cap or prior size check ensures "
                f"{f['tainted_var']} <= constant <= (skb capacity - headers).\n"
            )
        elif f.get('sink_arg_role') == 'size':
            entry += (
                f"    Size arg: {f['sink_fn']}()  arg {f['sink_arg_index']}  "
                f"line {f['sink_line']}\n"
                f"    Sink snippet:   {f['sink_snippet']}\n"
                f"    Note: for size-argument findings, check TWO independent "
                f"questions: (a) is {f['tainted_var']} bounded against the SOURCE "
                f"buffer (no OOB read of input)? (b) is it bounded against the "
                f"DESTINATION buffer or type size (no OOB write of output)?  A "
                f"guard covering source but not destination (or vice versa) is "
                f"incomplete.  If {f['tainted_var']} comes from a helper function, "
                f"consider what that function's maximum return value can be — if it "
                f"is structurally bounded (e.g. capped by a sizeof or a max-count "
                f"constant), the destination check may already be satisfied.\n"
            )
        elif f.get('category') == 'I':
            entry += (
                f"    Field read: {f['sink_fn']}  line {f['sink_line']}\n"
                f"    Snippet:        {f['sink_snippet']}\n"
                f"    Note: the field read itself is out-of-bounds if the buffer "
                f"is shorter than sizeof({f['taint_source_fn']}). Check whether "
                f"received_len >= sizeof(struct {f['taint_source_fn']}) is verified "
                f"before this line.\n"
            )
        else:
            entry += (
                f"    Sink: {f['sink_fn']}()  line {f['sink_line']}  "
                f"(arg {f.get('sink_arg_index', '?')}, "
                f"role={f.get('sink_arg_role', '?')})\n"
                f"    Sink snippet:   {f['sink_snippet']}\n"
            )
        repeats = [n for n in f.get('sink_lines', ()) if n != f['sink_line']]
        if repeats:
            entry += (
                f"    Also at line(s) {', '.join(str(n) for n in repeats)} — "
                f"the same value used the same way, with the same guard verdict, "
                f"so one answer covers all of them.\n"
            )
        # 'unknown' is a timed-out or model-dependent query; it says nothing
        # about the code, so rendering it would only add weight to the prompt.
        # The preamble states what the two verdicts mean and what each is worth;
        # repeating it per finding would cost more prompt than it buys.
        smt = f.get('smt') or {}
        if smt.get('verdict') == 'safe':
            entry += f"    SMT: PROVED — {smt['property']}: {smt['detail']}\n"
        elif smt.get('verdict') == 'witness':
            entry += (
                f"    SMT: COUNTEREXAMPLE — {smt['property']}: {smt['detail']}\n"
            )
            if smt['witness']:
                entry += (
                    "    Witness: "
                    + '  '.join(f'{k}={v}' for k, v in smt['witness'].items())
                    + "\n"
                )
        cc = f.get('caller_context') or {}
        if cc.get('determinable'):
            n     = cc.get('call_site_count', 0)
            label = f"{n} site{'s' if n != 1 else ''}"
            if cc.get('all_callers_guarded'):
                entry += (
                    f"    Caller context: ALL {label} guarded (static) — "
                    f"every caller validates param '{cc.get('param_name','?')}' "
                    f"before passing it here\n"
                )
            else:
                guarded_n = sum(
                    1 for s in cc.get('call_sites', []) if s.get('guarded') is True
                )
                entry += (
                    f"    Caller context: {guarded_n} of {label} guarded (static) — "
                    f"not all callers validate before passing the tainted parameter\n"
                )
        entry += (
            f"    Possibly guarded: {guard_tag}\n"
            f"    Scanner reason: {f['reason']}"
        )
        lines.append(entry)
    return '\n\n'.join(lines)


def _build_prompt(fn_name, short_file, fn_source, findings,
                  callee_sources=None, guard_sources=None, call_site_context=None,
                  guard_postconditions=None, file_context=None):
    sections = []

    if call_site_context:
        call_sites, total_count = call_site_context
        shown = len(call_sites)
        count_note = (f'First {shown} of {total_count} call site(s) shown.'
                      if total_count > shown else
                      f'All {total_count} call site(s) shown.')
        parts = [
            f'\n## Call sites — {fn_name}() is a static function (scope: {short_file})\n\n'
            f'{count_note}  Each entry shows two segments of the caller: the function '
            f'entry (first ~{_CALL_SITE_ENTRY_LINES} lines, where entry-level guards '
            f'and early-return checks typically appear) and the lines immediately before '
            f'the call.  A validation gate does not need to be adjacent to the call — '
            f'inspect the entry segment too.  If every call site shows a validation gate '
            f'firing (returning error on failure) before the call, its postcondition '
            f'protects all reachable paths inside {fn_name}().\n'
        ]
        for cs in call_sites:
            parts.append(
                f'\n### From {cs["caller"]}() at line {cs["call_line"]}\n'
                f'```c\n{cs["context"]}\n```\n'
            )
        sections.append(''.join(parts))

    if guard_sources:
        parts = ['\n## Guard callee source(s) — called between taint source and sink\n']
        for (callee_fn, callee_short_file), src in sorted(guard_sources.items()):
            parts.append(f'\n### {callee_fn}() in {callee_short_file}\n```c\n{src}\n```\n')
        sections.append(''.join(parts))

    if guard_postconditions:
        parts = ['\n## Known validator postconditions\n\n'
                 'Validators detected in the function body.  '
                 'A validator marked [called before taint source] was called on the '
                 'parent struct/buffer BEFORE the tainted field was extracted from it — '
                 'it still establishes safety for subsequent uses of that field if its '
                 'postcondition covers the relevant offset and size.  '
                 'A validator marked [called between taint source and sink] guards the '
                 'specific path from taint to use.  '
                 'In both cases, a successful return (0 / non-NULL) establishes the '
                 'stated postcondition.\n']
        for fn, entry in sorted(guard_postconditions.items()):
            self_tag = '  *(findings inside this function are part of the validation logic)*' \
                       if entry.get('is_self_validator') else ''
            timing = ('[called before taint source]'
                      if entry.get('pre_taint') else
                      '[called between taint source and sink]')
            parts.append(
                f'\n### {fn}()  {timing}{self_tag}\n'
                f'{entry.get("postcondition", "(no postcondition recorded)")}\n'
            )
        sections.append(''.join(parts))

    if callee_sources:
        parts = ['\n## Callee function source(s) — cross-function finding context\n']
        for (callee_fn, callee_short_file), src in sorted(callee_sources.items()):
            parts.append(f'\n### {callee_fn}() in {callee_short_file}\n```c\n{src}\n```\n')
        sections.append(''.join(parts))

    def _esc(s):
        return s.replace('{', '{{').replace('}', '}}')

    # File-level context from Stage 1.6 classification
    fc_parts = []
    if file_context:
        role = file_context.get('file_role', '')
        bounds = file_context.get('implicit_bounds', '')
        proto = file_context.get('protocol_context', '')
        if role and role != 'unknown':
            fc_parts.append(f'\n**File context (pre-classified):** {role}')
        if bounds:
            fc_parts.append(f'**Implicit bounds:** {bounds}')
        if proto:
            fc_parts.append(f'**Protocol context:** {proto}')
    file_context_section = ('\n' + '\n'.join(fc_parts) + '\n') if fc_parts else ''

    return _PROMPT_TEMPLATE.format(
        fn_name=fn_name,
        short_file=short_file,
        fn_source=_esc(fn_source),
        callee_sources_section=_esc(''.join(sections)),
        findings_text=_esc(_format_findings(findings)),
        file_context_section=_esc(file_context_section),
    )


# ---------------------------------------------------------------------------
# LLM call
# ---------------------------------------------------------------------------

def _call_llm(client, model, prompt, verbose,
              n_findings=1, thinking_budget=0, debug_fh=None, fn_label='', debug_lock=None):
    # Scale output budget with findings count; cap at the model's hard limit.
    # Base: 1024 tokens for outer JSON + overall_notes.
    # Per finding: ~512 tokens for 10 fields (some with multi-sentence strings).
    _BASE  = 1024
    _PER   = 512
    _MIN   = 3072
    _MAX   = 8192
    json_tokens = min(_MAX, max(_MIN, _BASE + n_findings * _PER))

    # A truncation is not a verdict about the code, so it must not be allowed to
    # become one: the budget is grown and the call repeated.  Gemini's dynamic
    # thinking is what drives this — it spends against the same cap as the answer
    # and can consume nearly all of it before the JSON starts.
    _ATTEMPTS = 3
    _GROWTH   = 2

    _RETRY_NOTE = (
        "IMPORTANT: your previous response was not valid JSON.  "
        "Output ONLY the JSON object — nothing before the opening brace, "
        "nothing after the closing brace, no markdown fences, no prose.\n\n"
    )

    _ctx = debug_lock if debug_lock is not None else nullcontext()

    def _dbg(title, body, footer=None):
        if debug_fh:
            with _ctx:
                _write_debug(debug_fh, title, body, footer)

    def _dbg_raw(text):
        if debug_fh:
            with _ctx:
                debug_fh.write(text)
                debug_fh.flush()

    last_exc = None
    need_note = False       # previous attempt returned something that was not JSON
    for attempt in range(_ATTEMPTS):
        msg_prompt = (_RETRY_NOTE + prompt) if need_note else prompt

        _dbg(f"{'PROMPT (retry)' if attempt else 'PROMPT'} — {fn_label}", msg_prompt)

        msg = client.generate(
            model=model,
            system=_SYSTEM,
            prompt=msg_prompt,
            max_tokens=json_tokens,
            thinking_budget=thinking_budget,
        )

        response_text = msg.text
        # The backend may apply a larger cap than we asked for (Gemini scales
        # ours up to leave room for thinking), so report what it actually used.
        limit = msg.output_limit or json_tokens

        if msg.thinking:
            _dbg(f'THINKING — {fn_label}', msg.thinking)
        _dbg(f'RESPONSE — {fn_label}', response_text,
             footer=(f"stop={msg.stop_reason}  in={msg.input_tokens}  "
                     f"out={msg.output_tokens}/{limit}"
                     + (f" (thinking {msg.thinking_tokens})"
                        if msg.thinking_tokens else '')))

        if msg.stop_reason == 'max_tokens':
            thought = (f", {msg.thinking_tokens} of them reasoning"
                       if msg.thinking_tokens else '')
            last_exc = ValueError(
                f"output truncated at {limit} tokens "
                f"({msg.output_tokens} used{thought}, {len(response_text)} chars of JSON)"
            )
            need_note = False
            if attempt + 1 < _ATTEMPTS:
                json_tokens *= _GROWTH
                _dbg_raw(f"\n[truncated at {limit} on attempt {attempt}, "
                         f"retrying with budget {json_tokens}]\n")
                continue
            break

        if verbose:
            suffix = ' (retry)' if attempt else ''
            print(f"[{len(response_text)} chars{suffix}]", end=' ')

        # Strip accidental fences, then extract the JSON object.
        # Search for {whitespace"assessment" to anchor on the schema root —
        # prose before the JSON may contain bare {} (e.g. "query_data = {}")
        # that raw_decode would parse as a valid but empty dict.
        text = re.sub(r'^```(?:json)?\s*', '', response_text, flags=re.MULTILINE)
        text = re.sub(r'\s*```$', '', text, flags=re.MULTILINE).strip()

        m = re.search(r'\{\s*"assessment"', text)
        start = m.start() if m else text.find('{')
        if start == -1:
            last_exc = ValueError(f"No JSON object in response: {text[:200]!r}")
            need_note = True
            continue
        decoder = json.JSONDecoder()
        try:
            obj, _ = decoder.raw_decode(text, start)
            return obj
        except json.JSONDecodeError as e:
            last_exc = ValueError(f"JSON parse error: {e}\n{text[start:start+300]}")
            need_note = True
            _dbg_raw(f"\n[JSON parse failed on attempt {attempt}, "
                     f"{'retrying' if attempt + 1 < _ATTEMPTS else 'giving up'}]: {e}\n")

    raise last_exc


def _write_debug(fh, title, body, footer=None):
    bar = '=' * 80
    fh.write(f"\n{bar}\n{title}\n{bar}\n{body}\n")
    if footer:
        fh.write(f"\n[{footer}]\n")
    fh.flush()


# ---------------------------------------------------------------------------
# Summary printer
# ---------------------------------------------------------------------------

def _wrap(text, prefix, width=100):
    sub = ' ' * len(prefix)
    return textwrap.fill(str(text), width=width, initial_indent=prefix,
                         subsequent_indent=sub, break_long_words=False)


def _print_summary(analyses, verbose):
    _LABEL = {
        'real_bug': 'BUG', 'false_positive': 'FP',
        'needs_validation': 'VALIDATE', 'mixed': 'MIXED', 'error': 'ERROR',
    }

    print(f"\n=== Stage 2 LLM Analysis Results ===")

    total_real = sum(
        sum(1 for f in a.get('findings', []) if f.get('real_bug'))
        for a in analyses
    )
    total_fp = sum(
        sum(1 for f in a.get('findings', []) if not f.get('real_bug'))
        for a in analyses
    )
    print(f"  {len(analyses)} function(s)  |  "
          f"{total_real} real bug(s)  |  {total_fp} false positive(s)\n")

    for a in analyses:
        fn = a.get('function', '?')
        assessment = a.get('assessment', 'error')
        conf = a.get('confidence', '?')
        label = _LABEL.get(assessment, assessment.upper())

        print(f"  {fn}():  [{label}]  confidence={conf}")

        notes = a.get('overall_notes', '')
        if notes:
            print(_wrap(notes, '    '))

        for f in a.get('findings', []):
            idx = f.get('finding_index', '?')
            real = f.get('real_bug', False)
            impact = f.get('impact', '')
            symptom = f.get('symptom', '')
            fix = f.get('suggested_fix', '')
            cve = f.get('cve_pattern', '')
            tag = 'BUG' if real else 'fp'

            impact_str = f'  impact={impact}' if impact and real else ''
            print(f"    #{idx} [{tag}]{impact_str}")

            if real:
                if symptom:
                    print(_wrap(symptom, '         symptom: '))
                if fix and (verbose or True):
                    print(_wrap(fix, '         fix: '))
                if cve:
                    print(_wrap(cve, '         cve_pattern: '))
            elif verbose:
                notes_f = f.get('notes', '')
                if notes_f:
                    print(_wrap(notes_f, '         (fp) '))

        print()
