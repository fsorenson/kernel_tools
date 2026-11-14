"""
Resolve named C preprocessor constants for the bounds checker.

Builds a constant table by parsing preproc_def nodes from a source file and
its direct #includes (up to two levels).  Evaluates simple expressions
(integer literals, arithmetic, macro references, sizeof of known structs).

Usage:
    table = build_defines_table(filepath, kernel_root)
    value = eval_constant('MGMT_ADD_EXT_ADV_PARAMS_MIN_SIZE', table)
    # → 18  (or None if unresolvable)
"""

import re
from pathlib import Path
from functools import lru_cache

from kernel_analysis.parsers.c_parser import parse_file, _walk, node_text


# ---------------------------------------------------------------------------
# Include path resolution
# ---------------------------------------------------------------------------

# Standard kernel include search roots relative to the kernel source root.
_KERNEL_INCLUDE_ROOTS = (
    'include',
    'include/uapi',
)


def find_kernel_header(include_path: str, file_dir: Path, kernel_root: Path) -> Path | None:
    """
    Locate a kernel header file given its include path.

    Handles both angle-bracket (`<net/bluetooth/hci.h>`) and quoted
    (`"smp.h"`) forms.  Returns an absolute Path if found, None otherwise.
    """
    # Strip surrounding < > or " "
    raw = include_path.strip().strip('<>').strip('"')

    candidates = [
        file_dir / raw,                                     # relative to source file
        *(kernel_root / root / raw for root in _KERNEL_INCLUDE_ROOTS),
    ]
    for p in candidates:
        if p.exists():
            return p
    return None


# ---------------------------------------------------------------------------
# Preproc_def extraction from a single file
# ---------------------------------------------------------------------------

@lru_cache(maxsize=256)
def _file_raw_defines(filepath: str) -> dict:
    """
    Parse `filepath` for `#define NAME VALUE` nodes.
    Returns {name: value_text} for every preproc_def found.
    Cached per file path string.
    """
    try:
        tree, source = parse_file(filepath)
    except Exception:
        return {}

    defines = {}
    for node in _walk(tree.root_node):
        if node.type != 'preproc_def':
            continue
        name_node = node.child_by_field_name('name')
        val_node  = node.child_by_field_name('value')
        if name_node is None or val_node is None:
            continue
        name = node_text(name_node, source)
        val  = node_text(val_node,  source).strip()
        if val:
            defines[name] = val
    return defines


@lru_cache(maxsize=256)
def _file_includes(filepath: str) -> list:
    """
    Return the raw include path strings found in `filepath`.
    Strips angle brackets and quotes; returns bare paths like 'net/bluetooth/hci.h'.
    Cached per file path string.
    """
    try:
        tree, source = parse_file(filepath)
    except Exception:
        return []

    paths = []
    for node in _walk(tree.root_node):
        if node.type != 'preproc_include':
            continue
        path_node = node.child_by_field_name('path')
        if path_node is None:
            continue
        raw = node_text(path_node, source).strip().strip('<>').strip('"')
        if raw:
            paths.append(raw)
    return paths


# ---------------------------------------------------------------------------
# Multi-file defines table
# ---------------------------------------------------------------------------

def build_defines_table(filepath: str | Path, kernel_root: str | Path,
                        max_depth: int = 2) -> dict:
    """
    Build a merged {name: value_text} table from `filepath` and its direct
    #includes up to `max_depth` levels.

    Does NOT follow system headers that are unlikely to contain kernel-
    specific size constants (glibc, compiler headers, etc.).
    """
    filepath   = Path(filepath)
    kernel_root = Path(kernel_root)
    file_dir   = filepath.parent

    merged = {}
    _collect(str(filepath), file_dir, kernel_root, merged, depth=0, max_depth=max_depth,
             visited=set())
    return merged


def _collect(filepath_str: str, file_dir: Path, kernel_root: Path,
             out: dict, depth: int, max_depth: int, visited: set):
    if filepath_str in visited or depth > max_depth:
        return
    visited.add(filepath_str)

    # Merge defines from this file (deeper files first so shallower overrides).
    if depth < max_depth:
        for raw_include in _file_includes(filepath_str):
            header = find_kernel_header(raw_include, file_dir, kernel_root)
            if header is not None:
                _collect(str(header), header.parent, kernel_root,
                         out, depth + 1, max_depth, visited)

    out.update(_file_raw_defines(filepath_str))


# ---------------------------------------------------------------------------
# Constant evaluation
# ---------------------------------------------------------------------------

# Matches a bare integer literal (decimal, hex, octal, with optional suffix).
_INT_RE = re.compile(r'^\s*([+-]?\s*(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*))\s*[uUlL]*\s*$')

# Matches sizeof(T) or sizeof(struct T) — captures the type name.
_SIZEOF_RE = re.compile(r'^\s*sizeof\s*\(\s*(?:struct\s+)?(\w+)\s*\)\s*$')


def eval_constant(name: str, defines: dict,
                  wire_struct_min_bytes: dict | None = None,
                  _depth: int = 0) -> int | None:
    """
    Try to evaluate a preprocessor constant to an integer.

    Returns the integer value, or None if the constant is not in `defines`
    or its value cannot be reduced to an integer with this evaluator.

    `wire_struct_min_bytes` is used to resolve `sizeof(struct T)` when the
    struct is a known wire-protocol struct; pass `_WIRE_STRUCT_MIN_BYTES`
    from taint_scanner for best results.
    """
    if _depth > 8:
        return None

    val_text = defines.get(name)
    if val_text is None:
        return None

    return _eval_expr(val_text.strip(), defines, wire_struct_min_bytes, _depth)


def _eval_expr(text: str, defines: dict,
               wire_struct_min_bytes: dict | None, depth: int) -> int | None:
    """Evaluate an expression string to an integer, or return None."""
    text = text.strip()
    if not text:
        return None

    # Strip outer parentheses.
    if text.startswith('(') and text.endswith(')'):
        return _eval_expr(text[1:-1], defines, wire_struct_min_bytes, depth)

    # Integer literal.
    m = _INT_RE.match(text)
    if m:
        try:
            return int(m.group(1).replace(' ', ''), 0)
        except ValueError:
            return None

    # sizeof(T).
    m = _SIZEOF_RE.match(text)
    if m:
        type_name = m.group(1)
        if wire_struct_min_bytes:
            sz = wire_struct_min_bytes.get(type_name)
            if sz is not None:
                return sz
        return None

    # Simple binary arithmetic: EXPR OP EXPR (handles +, -, *, /)
    # Try splitting at the LAST +/- not inside parens (lowest precedence).
    for op_char, op_fn in (('+', lambda a, b: a + b),
                           ('-', lambda a, b: a - b),
                           ('*', lambda a, b: a * b)):
        split = _split_at_op(text, op_char)
        if split is not None:
            lhs_v = _eval_expr(split[0], defines, wire_struct_min_bytes, depth)
            rhs_v = _eval_expr(split[1], defines, wire_struct_min_bytes, depth)
            if lhs_v is not None and rhs_v is not None:
                try:
                    return op_fn(lhs_v, rhs_v)
                except ZeroDivisionError:
                    return None

    # Bare identifier — treat as a macro reference.
    if re.match(r'^[A-Za-z_]\w*$', text):
        if text in defines:
            return _eval_expr(defines[text], defines, wire_struct_min_bytes, depth + 1)

    return None


def _split_at_op(text: str, op: str) -> tuple | None:
    """
    Split `text` at the rightmost occurrence of `op` that is not inside
    parentheses.  Returns (lhs, rhs) or None if the operator is not found
    at the top level.
    """
    depth = 0
    # Scan right-to-left so we split at lowest-precedence position.
    for i in range(len(text) - 1, -1, -1):
        c = text[i]
        if c == ')':
            depth += 1
        elif c == '(':
            depth -= 1
        elif c == op and depth == 0:
            lhs = text[:i].strip()
            rhs = text[i+1:].strip()
            if lhs and rhs:
                return lhs, rhs
    return None
