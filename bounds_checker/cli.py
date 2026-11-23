"""Bounds checker command-line entry point."""

import argparse
import json
import sys
import threading
import time
from datetime import datetime
from pathlib import Path


# ---------------------------------------------------------------------------
# Timing helpers
# ---------------------------------------------------------------------------

def _fmt_duration(secs):
    """Format a duration in seconds as [H:]M:SS.s"""
    tenths = int(secs * 10)
    s = tenths % 600 // 10
    m = tenths // 600 % 60
    h = tenths // 36000
    if h:
        return f'{h}:{m:02d}:{s:02d}'
    elif m:
        return f'{m}:{s:02d}'
    else:
        return f'{secs:.1f}s'


class ProgressTimer:
    """
    Context manager that prints a live elapsed-time line to stderr once per
    second while the block executes.  Only activates when stderr is a TTY and
    ``enabled`` is True; otherwise it is a no-op.

    The live line uses \\r so it stays on a single row and does not scroll the
    terminal.  It is cleared (and a stage-duration summary printed to stdout)
    when the block exits.
    """

    def __init__(self, label, enabled=True):
        self._label   = label
        self._start   = time.monotonic()
        self._stop    = threading.Event()
        self._enabled = enabled and sys.stderr.isatty()
        self._thread  = threading.Thread(target=self._run, daemon=True)

    def __enter__(self):
        if self._enabled:
            self._thread.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join()
        if self._enabled:
            # Erase the progress line before returning control to caller.
            print(f'\r{" " * 70}\r', end='', flush=True, file=sys.stderr)

    def elapsed(self):
        return time.monotonic() - self._start

    def _run(self):
        while not self._stop.wait(1.0):
            secs = time.monotonic() - self._start
            m, s = divmod(int(secs), 60)
            h, m = divmod(m, 60)
            if h:
                t = f'{h}:{m:02d}:{s:02d}'
            else:
                t = f'{m:02d}:{s:02d}'
            print(f'\r  {self._label}: {t} elapsed...',
                  end='', flush=True, file=sys.stderr)

from bounds_checker.config import build_arg_parser, load_config, KNOWN_MODELS
from bounds_checker.stages import (
    stage1_taint_scan, stage1_7_smt, stage1_5_callers, stage1_6_classify,
    stage2_llm_analysis,
)


def _main_merge(argv):
    """Handle: bc merge DIR [DIR ...] [--output DIR] [-v]"""
    from bounds_checker.stages import merge as merge_stage

    p = argparse.ArgumentParser(
        prog='bc merge',
        description='Merge multiple bounds-checker run directories into a unified report',
    )
    p.add_argument('run_dirs', metavar='DIR', nargs='+',
                   help='Run directories to merge (must contain stage1_taint_scan.json)')
    p.add_argument('--output', metavar='DIR',
                   help='Output directory (default: <first_run_parent>/merged_TIMESTAMP)')
    p.add_argument('--verbose', '-v', action='store_true')
    args = p.parse_args(argv)

    result = merge_stage.run(args.run_dirs, output_dir=args.output, verbose=args.verbose)
    return 0 if result else 1


def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'merge':
        return _main_merge(sys.argv[2:])

    parser = build_arg_parser()
    args = parser.parse_args()

    if args.list_models:
        print("Known model IDs (pass to --model or set llm.model in config):\n")
        for model_id, desc in KNOWN_MODELS:
            print(f"  {model_id:<36}  {desc}")
        print("\nProvider is auto-detected from environment variables (first match wins):")
        print("  GOOGLE_CLOUD_PROJECT          → Gemini via Vertex AI (uses ADC)")
        print("  GEMINI_API_KEY                → Gemini via API key")
        print("  ANTHROPIC_VERTEX_PROJECT_ID   → Anthropic via Vertex AI")
        print("  ANTHROPIC_API_KEY             → Anthropic direct")
        print()
        sys.exit(0)

    cfg = load_config(args.config, args)

    if not cfg['target']['source_dirs'] and not cfg['target']['source_paths']:
        print("Error: specify at least one path to scan (positional PATH, or "
              "--source-dir DIR)", file=sys.stderr)
        sys.exit(1)

    # Create run directory, naming it after the first scan target.
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')
    if cfg['target']['source_dirs']:
        label = cfg['target']['source_dirs'][0].replace('/', '_')
    else:
        first = cfg['target']['source_paths'][0]
        label = first.name  # file or dir basename
    run_dir = Path(cfg['output']['dir']) / f"{ts}_{label}"
    run_dir.mkdir(parents=True, exist_ok=True)

    # Save config snapshot (source_paths contains Path objects; stringify them).
    snapshot = {
        'kernel_source': str(cfg['kernel_source']),
        'target': {
            'source_dirs':  cfg['target']['source_dirs'],
            'source_paths': [str(p) for p in cfg['target']['source_paths']],
        },
        'categories': cfg['categories'],
    }
    (run_dir / 'config_snapshot.json').write_text(json.dumps(snapshot, indent=2))

    print(f"\n{'='*60}")
    print(f"  Kernel Bounds / Data Validation Checker")
    print(f"{'='*60}")
    print(f"Run directory: {run_dir}")
    print(f"Kernel source: {cfg['kernel_source']}")
    all_targets = (cfg['target']['source_dirs'] +
                   [str(p) for p in cfg['target']['source_paths']])
    print(f"Scan targets:  {', '.join(all_targets)}")
    print(f"Categories:    {', '.join(cfg['categories'])}")

    progress = getattr(args, 'progress', False)

    def _stage(label, fn, *a, **kw):
        """Run fn(*a, **kw) with a live progress timer and per-stage timing."""
        t0 = time.monotonic()
        with ProgressTimer(label, enabled=progress):
            result = fn(*a, **kw)
        print(f"  → {label} done in {_fmt_duration(time.monotonic() - t0)}")
        return result

    # Stage 1: taint scan
    cats = set(cfg['categories'])
    _TAINT_CATS = {'A', 'B', 'C', 'D', 'E', 'F', 'G1', 'G2', 'G3', 'H', 'I', 'J', 'K', 'L', 'M', 'R'}
    if cats & _TAINT_CATS:
        active = ', '.join(sorted(cats & _TAINT_CATS))
        print(f"\n--- Stage 1: Taint Scanner (Cat {active}) ---")
        s1 = _stage('Stage 1', stage1_taint_scan.run,
                    cfg, run_dir, verbose=args.verbose,
                    write_report=not cfg['smt']['enabled'])
    else:
        s1 = None

    # Stage 1.7: SMT refinement
    if s1 and cfg['smt']['enabled']:
        print("\n--- Stage 1.7: SMT Refinement ---")
        _stage('Stage 1.7', stage1_7_smt.run,
               cfg, run_dir, s1, verbose=args.verbose,
               n_workers=cfg['smt'].get('workers', 8))

    # Stage 1.5: caller enumeration
    if s1 and args.llm and s1.get('findings'):
        print("\n--- Stage 1.5: Caller Enumeration ---")
        _stage('Stage 1.5', stage1_5_callers.run,
               cfg, run_dir, s1, verbose=args.verbose)

    # Stage 1.6: file-level classification
    if s1 and args.llm and s1.get('findings'):
        print("\n--- Stage 1.6: File Classification ---")
        _stage('Stage 1.6', stage1_6_classify.run,
               cfg, run_dir, s1, verbose=args.verbose,
               n_workers=cfg['llm'].get('workers', 4))

    # Stage 2: LLM analysis
    if args.llm:
        print("\n--- Stage 2: LLM Analysis ---")
        if s1:
            cfg['llm']['enabled'] = True
            _stage('Stage 2', stage2_llm_analysis.run,
                   cfg, run_dir, s1,
                   verbose=args.verbose,
                   debug=args.debug,
                   thinking_budget=args.thinking,
                   n_workers=cfg['llm'].get('workers', 4))
        else:
            print("  Skipped — no Stage 1 findings.")

    print(f"\nDone. Artifacts in: {run_dir}")
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(130)
