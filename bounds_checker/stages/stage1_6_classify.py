"""
Stage 1.6: File-level classification pass.

Makes ONE LLM call per unique source file that has findings.  Returns a
short structured classification that Stage 2 uses in two ways:

1. Auto-dismiss: if file_role is 'request_encoder' (high confidence) every
   finding in that file is a false positive — no Stage 2 LLM call needed.

2. Context injection: the classification's implicit_bounds and
   protocol_context strings are prepended to each Stage 2 prompt so the
   LLM does not have to re-derive subsystem conventions for every function.

The model used here is configured separately (llm.classify_model) so a
cheaper/faster model can be used for the lightweight classification task.
Falls back to the main llm.model if classify_model is not set.
"""

import json
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


# ---------------------------------------------------------------------------
# Classification prompt
# ---------------------------------------------------------------------------

_CLASS_SYSTEM = """\
You are a Linux kernel static analysis assistant.  Your task is to classify \
a kernel source file so that a downstream taint-analysis reviewer can \
interpret its findings correctly.

Respond ONLY with the JSON object described below — no prose, no markdown fences.
"""

_CLASS_PROMPT = """\
Classify this kernel source file for taint-analysis purposes.

File: {rel_path}
Functions with scanner findings: {fn_names}
Taint-source calls observed: {taint_sources}

Code sample (first non-trivial lines of the file):
```c
{code_sample}
```

Return a JSON object with these fields:

{{
  "file_role": "<one of: response_decoder | request_encoder | mixed | utility>",
  "confidence": "<one of: high | medium | low>",
  "implicit_bounds": "<one sentence describing any implicit bounds mechanism that \
makes server-supplied values safe WITHOUT explicit if-checks, or empty string if none>",
  "protocol_context": "<one sentence of subsystem/protocol context relevant to \
evaluating these findings, or empty string>",
  "auto_fp_reason": "<if file_role is request_encoder: one sentence explaining why \
all taint findings are false positives; otherwise empty string>"
}}

Guidance:
- response_decoder: the file decodes/parses data received from a server, peer, or \
disk — taint flows are real and security-relevant.
- request_encoder: the file builds outgoing requests or writes data — endian \
conversions (le32_to_cpu, be32_to_cpup) are applied to values the KERNEL wrote \
(cpu_to_le32), so the round-tripped value is locally controlled, not server-supplied.
- mixed: some functions decode, others encode.
- utility: internal helpers that neither decode server data nor build requests.

For implicit_bounds, common examples:
- NFS XDR: "xdr_inline_decode() validates per-element data availability; a \
server-supplied count N is implicitly bounded by remaining XDR buffer bytes."
- None: ""
"""

# Max lines of code sample to send
_SAMPLE_LINES = 40


def _code_sample(filepath):
    """Return up to _SAMPLE_LINES of meaningful (non-blank, non-comment) lines."""
    try:
        lines = Path(filepath).read_text(errors='replace').splitlines()
    except OSError:
        return ''
    out = []
    in_block = False
    for ln in lines:
        s = ln.strip()
        if s.startswith('/*'):
            in_block = True
        if in_block:
            if '*/' in s:
                in_block = False
            continue
        if not s or s.startswith('//') or s.startswith('#include') or s.startswith('# '):
            continue
        out.append(ln)
        if len(out) >= _SAMPLE_LINES:
            break
    return '\n'.join(out)


def _classify_file(client, model, rel_path, filepath, fn_names, taint_sources, verbose):
    """Make one LLM call and return the classification dict, or None on error."""
    sample = _code_sample(filepath)
    prompt = _CLASS_PROMPT.format(
        rel_path=rel_path,
        fn_names=', '.join(sorted(fn_names)),
        taint_sources=', '.join(sorted(taint_sources)) or '(none observed)',
        code_sample=sample,
    )
    if verbose:
        print(f"    [1.6] classifying {rel_path} ...")
    try:
        resp = client.generate(
            model=model,
            system=_CLASS_SYSTEM,
            prompt=prompt,
            max_tokens=512,
        )
        text = resp.text.strip()
        # Strip markdown fences if present
        if text.startswith('```'):
            text = '\n'.join(text.splitlines()[1:])
            if text.endswith('```'):
                text = text[:-3].rstrip()
        result = json.loads(text)
        result['file'] = filepath
        result['rel_path'] = rel_path
        return result
    except Exception as exc:
        return {
            'file': filepath,
            'rel_path': rel_path,
            'file_role': 'unknown',
            'confidence': 'low',
            'implicit_bounds': '',
            'protocol_context': '',
            'auto_fp_reason': '',
            'error': str(exc),
        }


def run(cfg, run_dir, stage1_output, verbose=False, n_workers=4):
    """
    Classify each unique source file that has findings.

    Annotates each finding in stage1_output['findings'] in place with a
    'file_context' dict.  Writes stage1_6_classify.json.
    Returns the classifications dict keyed by filepath.
    """
    findings = stage1_output.get('findings', [])
    if not findings:
        print("Stage 1.6 (classify): no findings.")
        return {}

    # Build per-file metadata
    by_file = defaultdict(lambda: {'fn_names': set(), 'taint_sources': set()})
    for f in findings:
        fp = f.get('file', '')
        if fp:
            by_file[fp]['fn_names'].add(f.get('function', ''))
            src_fn = f.get('taint_source_fn', '')
            if src_fn:
                by_file[fp]['taint_sources'].add(src_fn)

    # Resolve relative paths
    kernel_root = str(cfg.get('kernel_source', '/home/src/linux'))

    def _rel(filepath):
        p = str(filepath)
        if p.startswith(kernel_root + '/'):
            return p[len(kernel_root) + 1:]
        return p

    n_files = len(by_file)

    cfg_model = cfg.get('llm', {}).get('classify_model') or cfg.get('llm', {}).get('model')
    try:
        from bounds_checker.llm_client import make_client
        client, model = make_client(model=cfg_model)
    except RuntimeError as e:
        print(f"Stage 1.6 (classify): {e}", file=sys.stderr)
        return {}

    import sys
    provider_tag = f" [{client.provider}]" if client.provider != 'anthropic' else ''
    workers_str = f', {n_workers} workers' if n_workers > 1 else ''
    print(f"Stage 1.6 (classify): classifying {n_files} file(s) with {model}{provider_tag}{workers_str}")

    classifications = {}   # filepath → classification dict
    lock = threading.Lock()
    done = [0]

    def _work(filepath, meta):
        rel_path = _rel(filepath)
        result = _classify_file(
            client, model, rel_path, filepath,
            meta['fn_names'], meta['taint_sources'], verbose,
        )
        with lock:
            done[0] += 1
            role = result.get('file_role', '?')
            conf = result.get('confidence', '?')
            err = f" [error: {result.get('error','')}]" if 'error' in result else ''
            print(f"  [{done[0]}/{n_files}] {rel_path} → {role} ({conf}){err}")
        return filepath, result

    with ThreadPoolExecutor(max_workers=n_workers) as executor:
        futures = {
            executor.submit(_work, fp, meta): fp
            for fp, meta in by_file.items()
        }
        for future in as_completed(futures):
            try:
                filepath, result = future.result()
                classifications[filepath] = result
            except Exception as e:
                fp = futures[future]
                print(f"  [error] {fp}: {e}")

    # Annotate findings with their file's classification
    for f in findings:
        fp = f.get('file', '')
        cls = classifications.get(fp)
        if cls:
            f['file_context'] = {
                'file_role':       cls.get('file_role', 'unknown'),
                'confidence':      cls.get('confidence', 'low'),
                'implicit_bounds': cls.get('implicit_bounds', ''),
                'protocol_context': cls.get('protocol_context', ''),
                'auto_fp_reason':  cls.get('auto_fp_reason', ''),
            }

    # Summarise
    n_encoder = sum(
        1 for c in classifications.values()
        if c.get('file_role') == 'request_encoder'
        and c.get('confidence') == 'high'
    )
    n_decoder = sum(1 for c in classifications.values() if c.get('file_role') == 'response_decoder')
    n_mixed   = sum(1 for c in classifications.values() if c.get('file_role') == 'mixed')
    print(f"Stage 1.6: {n_decoder} decoder, {n_encoder} encoder (high-conf, will auto-dismiss), "
          f"{n_mixed} mixed, {n_files - n_decoder - n_encoder - n_mixed} other")

    # Write output
    output = {
        'stage':           'file_classification',
        'model':           model,
        'files_classified': n_files,
        'classifications': list(classifications.values()),
    }
    out_path = Path(run_dir) / 'stage1_6_classify.json'
    out_path.write_text(json.dumps(output, indent=2))
    print(f"Stage 1.6 output: {out_path}")
    return classifications
