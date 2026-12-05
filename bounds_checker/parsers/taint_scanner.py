"""
Intra-procedural taint scanner for kernel C code.

Tracks server-supplied values from their origin (calls to endian-conversion
and unaligned-read functions) through assignments and expressions to dangerous
sinks (memcpy, kmalloc, array indexing, etc.) without an intervening bounds check.

Categories detected:
  A — tainted value → pointer arithmetic → used as ptr argument to memory op
  B — tainted value → size argument to memory op or allocator
  C — tainted value → array subscript
  F — tainted value → loop iteration count
  H — tainted wide value stored in a narrower integer type (silent truncation)

Each finding includes the taint source location, the sink location, and a
"possibly_guarded" flag indicating whether a conditional on the tainted variable
appears between the source and sink (line-number heuristic; the LLM stage
reasons about it more carefully).  When a conditional is present but does not
answer the question the sink asks, "guard_kind" says which way it falls short —
see _find_guards_between.
"""

import re
from collections import namedtuple

from kernel_analysis.parsers.c_parser import (
    _walk, node_text, get_source_line,
    find_calls_to, extract_local_array_decls, find_alloc_vars,
    ALLOC_FUNCS, TYPE_NODES,
)


# ---------------------------------------------------------------------------
# Taint sources: functions that return server/network-supplied values
# ---------------------------------------------------------------------------

TAINT_SOURCES = frozenset({
    # Unaligned LE reads (most common in SMB/CIFS)
    'get_unaligned_le16', 'get_unaligned_le32', 'get_unaligned_le64',
    'get_unaligned_le8',
    # Unaligned BE reads (NFS, others)
    'get_unaligned_be16', 'get_unaligned_be32', 'get_unaligned_be64',
    'get_unaligned_be8',
    # Endian conversion from __le/__be struct fields
    'le16_to_cpu', 'le32_to_cpu', 'le64_to_cpu',
    'be16_to_cpu', 'be32_to_cpu', 'be64_to_cpu',
    # Double-underscore internal variants — same semantics, used directly in
    # some subsystems (Bluetooth hci_codec.c etc.)
    '__le16_to_cpu', '__le32_to_cpu', '__le64_to_cpu',
    '__be16_to_cpu', '__be32_to_cpu', '__be64_to_cpu',
    # Pointer-dereference variants — take a __be32 * / __le32 * and return the
    # native integer.  Dominant pattern in NFS/sunrpc XDR decoders (nfs4xdr.c etc.)
    'le16_to_cpup', 'le32_to_cpup', 'le64_to_cpup',
    'be16_to_cpup', 'be32_to_cpup', 'be64_to_cpup',
    # In-place endian store/load helpers that return the value
    'le16_to_cpus', 'le32_to_cpus', 'le64_to_cpus',
    # ntohs / ntohl (network byte order, used in some subsystems)
    'ntohs', 'ntohl', 'ntohe',
    # JFFS2 bi-endian flash helpers — same call-return shape as le32_to_cpu
    'je16_to_cpu', 'je32_to_cpu',
    # BeFS (Be Filesystem) bi-endian disk helpers
    'fs16_to_cpu', 'fs32_to_cpu', 'fs64_to_cpu',
    # Ceph protocol wire-data decoders (direct return form; *_safe form uses
    # output pointer and is not covered here)
    'ceph_decode_8', 'ceph_decode_16', 'ceph_decode_32', 'ceph_decode_64',
})

# Output-parameter taint sources: standalone calls that deliver tainted data
# via an argument rather than a return value.
#
# Format: {function_name: (arg_index, bit_width)}
#   arg_index — 0-based index of the output argument
#   bit_width — natural width of the tainted value, or None if unknown
#
# Two argument styles are handled automatically:
#   plain identifier  ceph_decode_32_safe(p, end, v, bad)  → arg[2] = v
#   address-of       xdr_stream_decode_u32(xdr, &count)   → arg[1] = &count → 'count'
_OUTPUT_TAINT_CALLS = {
    # Ceph bounds-checked decode macros (p, end, v, bad) — arg 2 = output var
    'ceph_decode_8_safe':  (2,  8),
    'ceph_decode_16_safe': (2, 16),
    'ceph_decode_32_safe': (2, 32),
    'ceph_decode_64_safe': (2, 64),
    # NFS/sunrpc XDR stream helpers (xdr, &var) — arg 1 = output pointer
    'xdr_stream_decode_u32': (1, 32),
    'xdr_stream_decode_u64': (1, 64),
    'xdr_stream_decode_u16': (1, 16),
}

# Maps each taint source to its natural return-value bit width.
# Used by Category H to detect when a wide server-supplied value is stored
# in a narrower integer type (silent truncation).
TAINT_SOURCE_WIDTHS = {
    'get_unaligned_le8':  8,  'get_unaligned_be8':  8,
    'get_unaligned_le16': 16, 'get_unaligned_be16': 16,
    'get_unaligned_le32': 32, 'get_unaligned_be32': 32,
    'get_unaligned_le64': 64, 'get_unaligned_be64': 64,
    'le16_to_cpu': 16, 'be16_to_cpu': 16, 'le16_to_cpus': 16,
    'le32_to_cpu': 32, 'be32_to_cpu': 32, 'le32_to_cpus': 32,
    'le64_to_cpu': 64, 'be64_to_cpu': 64, 'le64_to_cpus': 64,
    '__le16_to_cpu': 16, '__be16_to_cpu': 16,
    '__le32_to_cpu': 32, '__be32_to_cpu': 32,
    '__le64_to_cpu': 64, '__be64_to_cpu': 64,
    'le16_to_cpup': 16, 'be16_to_cpup': 16,
    'le32_to_cpup': 32, 'be32_to_cpup': 32,
    'le64_to_cpup': 64, 'be64_to_cpup': 64,
    'ntohs': 16, 'ntohl': 32, 'ntohe': 32,
    'je16_to_cpu': 16, 'je32_to_cpu': 32,
    'fs16_to_cpu': 16, 'fs32_to_cpu': 32, 'fs64_to_cpu': 64,
    'ceph_decode_8': 8, 'ceph_decode_16': 16,
    'ceph_decode_32': 32, 'ceph_decode_64': 64,
}

# ---------------------------------------------------------------------------
# Dangerous sinks: functions where a tainted argument is a bug
# ---------------------------------------------------------------------------

# Maps function name → argument role classification:
#   'size_args'   — argument indices that are sizes/lengths (Category B)
#   'ptr_args'    — argument indices that are destination/source pointers
#                   where a tainted value used in pointer arithmetic lands (Category A)
#   'alloc'       — True if this is an allocator (size_args is the allocation size)
#
# Argument indices are 0-based.

DANGEROUS_SINKS = {
    # Memory operations
    'memcpy':            {'size_args': [2], 'ptr_args': [0, 1]},
    'memmove':           {'size_args': [2], 'ptr_args': [0, 1]},
    'memset':            {'size_args': [2], 'ptr_args': [0]},
    'memcmp':            {'size_args': [2], 'ptr_args': [0, 1]},
    # String operations
    'strncpy':           {'size_args': [2], 'ptr_args': [0]},
    'strlcpy':           {'size_args': [2], 'ptr_args': [0]},
    'strlcat':           {'size_args': [2], 'ptr_args': [0]},
    'strncmp':           {'size_args': [2]},
    'strncat':           {'size_args': [2], 'ptr_args': [0]},
    'snprintf':          {'size_args': [1], 'ptr_args': [0]},
    'scnprintf':         {'size_args': [1], 'ptr_args': [0]},
    # User-space copy
    'copy_to_user':      {'size_args': [2], 'ptr_args': [1]},
    'copy_from_user':    {'size_args': [2], 'ptr_args': [0]},
    '__copy_to_user':    {'size_args': [2], 'ptr_args': [1]},
    '__copy_from_user':  {'size_args': [2], 'ptr_args': [0]},
    'put_user':          {'size_args': []},   # single value — flag if ptr is tainted
    # Allocation — size argument
    'kmalloc':           {'size_args': [0], 'alloc': True},
    'kzalloc':           {'size_args': [0], 'alloc': True},
    'kvmalloc':          {'size_args': [0], 'alloc': True},
    'kvzalloc':          {'size_args': [0], 'alloc': True},
    'vmalloc':           {'size_args': [0], 'alloc': True},
    'vzalloc':           {'size_args': [0], 'alloc': True},
    '__kmalloc':         {'size_args': [0], 'alloc': True},
    'kmalloc_node':      {'size_args': [0], 'alloc': True},
    'kzalloc_node':      {'size_args': [0], 'alloc': True},
    'krealloc':          {'size_args': [1], 'alloc': True},
    'krealloc_array':    {'size_args': [1, 2], 'alloc': True, 'is_counted': True},
    'devm_kmalloc':      {'size_args': [1], 'alloc': True},
    'devm_kzalloc':      {'size_args': [1], 'alloc': True},
    'devm_krealloc':     {'size_args': [2], 'alloc': True},
    'devm_krealloc_array': {'size_args': [2, 3], 'alloc': True, 'is_counted': True},
    # Two-argument allocators (count × element size): both args are relevant
    'kcalloc':           {'size_args': [0, 1], 'alloc': True, 'is_counted': True},
    'kmalloc_array':     {'size_args': [0, 1], 'alloc': True, 'is_counted': True},
    'devm_kcalloc':      {'size_args': [1, 2], 'alloc': True, 'is_counted': True},
    'kcalloc_node':      {'size_args': [0, 1], 'alloc': True, 'is_counted': True},
    'kvcalloc':          {'size_args': [0, 1], 'alloc': True, 'is_counted': True},
    'kvmalloc_array':    {'size_args': [0, 1], 'alloc': True, 'is_counted': True},
    # SKB allocators — size arg controls the data area; treated as Cat B
    'alloc_skb':             {'size_args': [0], 'alloc': True},
    '__alloc_skb':           {'size_args': [0], 'alloc': True},
    'netdev_alloc_skb':      {'size_args': [1], 'alloc': True},
    'dev_alloc_skb':         {'size_args': [0], 'alloc': True},
    '__dev_alloc_skb':       {'size_args': [0], 'alloc': True},
    '__netdev_alloc_skb':    {'size_args': [1], 'alloc': True},
    'napi_alloc_skb':        {'size_args': [1], 'alloc': True},
    # SKB expansion sinks — tainted len panics via BUG_ON when len > tailroom/headroom
    'skb_put':               {'size_args': [1]},
    'skb_push':              {'size_args': [1]},
    '__skb_put':             {'size_args': [1]},
    '__skb_push':            {'size_args': [1]},
    'skb_put_data':          {'size_args': [2], 'ptr_args': [1]},
    '__skb_put_data':        {'size_args': [2], 'ptr_args': [1]},
}

_ALLOC_FNS = frozenset(k for k, v in DANGEROUS_SINKS.items() if v.get('alloc'))

# Functions that convert potentially-unterminated server data into a
# kernel-allocated, NUL-terminated string.  Their return value is always safe
# to pass to strlen() regardless of what the server sent, so taint does not
# propagate through them for strlen/size-argument purposes.
_NUL_TERM_CONVERTERS = frozenset({
    'cifs_strndup_from_utf16',  # UTF-16 wire → NUL-terminated UTF-8 kstring
    'cifs_strndup_from_utf8',   # UTF-8 wire → NUL-terminated kstring (ksmbd)
})


def _rhs_is_alloc(rhs, source):
    """
    Whether `rhs` is exactly an allocator call, casts and parens aside.

    Requiring it to be the whole expression matters: `kmalloc(n, GFP) + off`
    is not an allocation result, it is an offset into one.
    """
    n = rhs
    while n is not None and n.type in ('cast_expression', 'parenthesized_expression'):
        n = n.child_by_field_name('value') or (
            n.children[1] if n.type == 'parenthesized_expression'
            and len(n.children) > 1 else None)
    if n is None or n.type != 'call_expression':
        return False
    fn_id = next((c for c in n.children if c.type == 'identifier'), None)
    return fn_id is not None and node_text(fn_id, source) in _ALLOC_FNS


def _rhs_is_nul_term_converter(rhs, source):
    """Whether `rhs` is a call to a function that always returns a NUL-terminated string."""
    n = rhs
    while n is not None and n.type in ('cast_expression', 'parenthesized_expression'):
        n = n.child_by_field_name('value') or (
            n.children[1] if n.type == 'parenthesized_expression'
            and len(n.children) > 1 else None)
    if n is None or n.type != 'call_expression':
        return False
    fn_id = next((c for c in n.children if c.type == 'identifier'), None)
    return fn_id is not None and node_text(fn_id, source) in _NUL_TERM_CONVERTERS


# For Category C: these operators produce a subscript expression
_SUBSCRIPT_NODE = 'subscript_expression'

# ---------------------------------------------------------------------------
# Category H: type-width narrowing tables
# ---------------------------------------------------------------------------

# Maps C integer type names → bit width.  Only covers types that actually
# appear in kernel protocol parsing code; excludes pointer types.
_TYPE_WIDTHS = {
    # Kernel u/s typedefs
    'u8': 8,  '__u8': 8,  's8': 8,  '__s8': 8,
    'u16': 16, '__u16': 16, 's16': 16, '__s16': 16,
    'u32': 32, '__u32': 32, 's32': 32, '__s32': 32,
    'u64': 64, '__u64': 64, 's64': 64, '__s64': 64,
    # Endian-annotated types (same underlying width)
    '__le16': 16, '__be16': 16,
    '__le32': 32, '__be32': 32,
    '__le64': 64, '__be64': 64,
    # POSIX fixed-width
    'uint8_t': 8,  'int8_t': 8,
    'uint16_t': 16, 'int16_t': 16,
    'uint32_t': 32, 'int32_t': 32,
    'uint64_t': 64, 'int64_t': 64,
    # C primitives (kernel assumes LP64)
    'char': 8,  'unsigned char': 8,
    'short': 16, 'unsigned short': 16,
    'int': 32,  'unsigned int': 32, 'unsigned': 32,
    'long': 64, 'unsigned long': 64,
}


def _get_type_width(type_text):
    """Return bit width of a C integer type string, or None if unknown/pointer."""
    return _TYPE_WIDTHS.get(type_text.strip())


def _build_local_widths(fn_body, source):
    """
    Return {var_name: bit_width} for integer variables declared in fn_body.
    Skips pointer declarators; only covers scalar integer locals.

    Variables declared multiple times with conflicting widths (e.g. same name
    in if/else branches with different types) are excluded — we can't safely
    determine the intended width without scope tracking.
    """
    widths = {}
    conflicts = set()
    for n in _walk(fn_body):
        if n.type != 'declaration':
            continue
        type_node = n.child_by_field_name('type')
        if type_node is None:
            continue
        width = _get_type_width(node_text(type_node, source))
        if width is None:
            continue
        for child in n.children:
            if child.type == 'init_declarator':
                decl = child.children[0] if child.children else None
                if decl and decl.type == 'identifier':
                    name = node_text(decl, source)
                    if name in widths and widths[name] != width:
                        conflicts.add(name)
                    elif name not in conflicts:
                        widths[name] = width
            elif child.type == 'identifier':
                name = node_text(child, source)
                if name in widths and widths[name] != width:
                    conflicts.add(name)
                elif name not in conflicts:
                    widths[name] = width
            # pointer_declarator → skip (not an integer scalar)
    for name in conflicts:
        widths.pop(name, None)
    return widths


# Overflow-safe size helpers: if any of these wrap the size argument (or an
# operand within it), the arithmetic is already overflow-checked — don't flag.
_SAFE_SIZE_HELPERS = frozenset({
    'array_size',           # array_size(n, size) → SIZE_MAX on overflow
    'array3_size',          # array3_size(a, b, c)
    'size_mul',             # 5.8+: size_mul(a, b)
    'size_add',             # 5.8+: size_add(a, b)
    'struct_size',          # struct_size(p, member, n) for trailing-array allocs
    'flex_array_size',      # flex_array_size(p, member, n) → saturates on overflow
    'check_mul_overflow',   # explicit check; caller handles the error path
    'check_add_overflow',
    'saturate_add',
})

# ---------------------------------------------------------------------------
# Category D: unterminated string (strlen / strlcpy on server-supplied buffer)
# ---------------------------------------------------------------------------
#
# Maps function name → index of the argument that must be null-terminated.
# These functions assume null termination without enforcing a length bound on
# the source buffer.  strlcpy is included because it limits the *destination*
# copy length but still internally calls strlen on the source.
_STRING_UNSAFE_SINKS = {
    'strlen':  0,
    'strlcpy': 1,   # strlcpy(dst, src, n)   — still strlen's src
    'strcat':  1,   # strcat(dst, src)
    'strdup':  0,
    'kstrdup': 0,
}

# Calls that establish a safe bounded-length search — constitute a guard for Cat D.
_STRING_SAFE_CALLS = frozenset({'strnlen', 'memchr', 'memchr_inv'})

# ---------------------------------------------------------------------------
# Category M: %s over-read via format function (printk / cifs_dbg / seq_printf)
# ---------------------------------------------------------------------------
#
# Maps function name → 0-based index of the format-string argument.
# Any tainted pointer argument matching a bare `%s` (no .precision) is flagged.
_FORMAT_SINK_FNS = {
    # kernel printk family
    'printk':              0,
    'pr_err':              0,  'pr_warn':     0,  'pr_info':  0,
    'pr_debug':            0,  'pr_notice':   0,  'pr_cont':  0,
    # device-model helpers (dev, device first arg)
    'dev_err':             1,  'dev_warn':    1,  'dev_info': 1,
    'dev_dbg':             1,  'dev_notice':  1,
    # netdev helpers
    'netdev_err':          1,  'netdev_warn': 1,  'netdev_info': 1,
    # Bluetooth
    'bt_dev_err':          1,  'bt_dev_warn': 1,  'bt_dev_dbg': 1,
    # CIFS/SMB logging macros
    'cifs_dbg':            1,  'cifs_server_dbg': 2, 'cifs_tcon_dbg': 2,
    # seq_file output
    'seq_printf':          1,
}


def _percent_s_arg_indices(fmt: str) -> list:
    """
    Return the 0-based argument indices for each bare `%s` (no `.precision`)
    in `fmt`.  Argument index counts all consumed format specifiers including
    `*` width/precision.  `%%` is skipped.  `%.*s` and `%.Ns` are bounded
    and excluded.  Other specifiers advance the counter but are not returned.
    """
    result = []
    arg_idx = 0
    i = 0
    while i < len(fmt):
        if fmt[i] != '%':
            i += 1
            continue
        i += 1
        if i >= len(fmt):
            break
        if fmt[i] == '%':     # literal %%
            i += 1
            continue
        # flags: [0+- #'*]
        while i < len(fmt) and fmt[i] in '0+- #\'':
            i += 1
        # width: * or digits
        if i < len(fmt) and fmt[i] == '*':
            arg_idx += 1      # `*` consumes an argument
            i += 1
        else:
            while i < len(fmt) and fmt[i].isdigit():
                i += 1
        # precision: .* or .digits
        has_precision = False
        if i < len(fmt) and fmt[i] == '.':
            has_precision = True
            i += 1
            if i < len(fmt) and fmt[i] == '*':
                arg_idx += 1  # `.*` consumes an argument
                i += 1
            else:
                while i < len(fmt) and fmt[i].isdigit():
                    i += 1
        # length modifier
        while i < len(fmt) and fmt[i] in 'hlLzjt':
            i += 1
            if i < len(fmt) and fmt[i] in 'hl':
                i += 1        # hh, ll
        # specifier
        if i < len(fmt):
            if fmt[i] == 's' and not has_precision:
                result.append(arg_idx)
            arg_idx += 1
            i += 1
    return result


def _extract_format_string(node, source) -> str:
    """
    Return the decoded string value of a string-literal node, or '' if the
    node is not a string literal.  Handles simple C string escape sequences.
    Adjacent string literal concatenation is handled by joining all
    string_content children.
    """
    if node is None:
        return ''
    t = node.type
    if t not in ('string_literal', 'concatenated_string'):
        return ''
    raw = node_text(node, source)
    if not raw:
        return ''
    # Strip surrounding quotes (simple "..." or L"..." etc.)
    # For concatenated strings, join all quoted segments.
    import re
    segments = re.findall(r'"((?:[^"\\]|\\.)*)"', raw)
    joined = ''.join(segments)
    # Minimal escape decoding — only need to track specifier positions
    return joined

# Variable names that conventionally hold error/return codes in kernel C.
# Storing a server-supplied u32 in an `int rc` is intentional (error codes are
# signed), so Cat H sign-conversion is suppressed for these names.
_ERROR_CODE_VARS = frozenset({
    'rc', 'ret', 'err', 'error', 'retval', 'rval', 'result', 'status',
    'r', 'rv', 'retcode',
})


# ---------------------------------------------------------------------------
# Server-response struct provenance (Step 1 of alias analysis)
# ---------------------------------------------------------------------------

# Struct types that are definitionally server-supplied in the CIFS/SMB
# client.  A pointer to one of these was cast from a received network
# buffer; field reads on it are server-controlled even without an endian
# helper.  Used by Step 2 to source taint from u8/single-byte fields.
#
# Only response-only types are included here.  Dual-use types (smb2_hdr,
# Wire-receive struct tables are loaded from
# bounds_checker/data/wire_structs/*.yaml at import time.
# Each file lists protocol-specific struct types that are definitionally
# received from the network and never constructed locally.
#
# _SERVER_RESPONSE_STRUCTS: frozenset of all loaded response struct names.
# _WIRE_STRUCT_MIN_BYTES:   {name: min_bytes} for alias-guard size comparison.


def _load_wire_struct_tables():
    """
    Load per-protocol wire-struct tables from data/wire_structs/*.yaml.

    Each file may contain:
      response_structs: {name: min_bytes}  — server-received types; added to
          both _SERVER_RESPONSE_STRUCTS and _WIRE_STRUCT_MIN_BYTES.
      dual_use_sizes: {name: min_bytes}    — types that appear in both sent
          and received structs (NOT added to _SERVER_RESPONSE_STRUCTS) but
          whose sizes are needed for alias-guard size comparison (Step 5).

    Returns (response_structs frozenset, min_bytes dict).  Files are processed
    in sorted name order; later files override min_bytes for shared names.
    """
    import yaml
    from pathlib import Path

    data_dir = Path(__file__).resolve().parent.parent / 'data' / 'wire_structs'
    rsp_structs = {}    # name -> min_bytes (added to _SERVER_RESPONSE_STRUCTS)
    extra_sizes = {}    # name -> min_bytes (size table only, not rsp set)

    if not data_dir.is_dir():
        return frozenset(), {}

    def _to_int(val):
        return int(val) if isinstance(val, (int, float)) else 0

    for yaml_path in sorted(data_dir.glob('*.yaml')):
        try:
            with open(yaml_path) as fh:
                data = yaml.safe_load(fh) or {}
        except Exception:
            continue
        for name, val in (data.get('response_structs') or {}).items():
            rsp_structs[name] = _to_int(val)
        for name, val in (data.get('dual_use_sizes') or {}).items():
            extra_sizes[name] = _to_int(val)

    min_bytes = {**extra_sizes, **rsp_structs}   # rsp_structs wins on conflict
    return frozenset(rsp_structs), min_bytes


_SERVER_RESPONSE_STRUCTS, _WIRE_STRUCT_MIN_BYTES = _load_wire_struct_tables()


def _ptr_is_server_response(var_name, var_type_map):
    """
    True if var_name is declared with a known server-response struct type.

    var_type_map maps variable names to their declared struct-type names
    (from build_var_type_map).  Returns False when the variable is absent
    from the map (type unknown or not a struct pointer) or its type is not
    in _SERVER_RESPONSE_STRUCTS.
    """
    return var_type_map.get(var_name) in _SERVER_RESPONSE_STRUCTS


def _field_expr_ptr(node, source):
    """
    If node is `ptr->field` or `(type)ptr->field`, return the pointer
    variable name.  Returns None for all other shapes.

    Peels one cast so that `(u8)rsp->DataOffset` is treated the same as
    `rsp->DataOffset`.  Only a bare identifier on the left of `->` is
    accepted — `ptr->inner->field` and computed pointers are not.
    """
    n = node
    if n is None:
        return None
    if n.type == 'cast_expression':
        inner = n.child_by_field_name('value')
        if inner is not None:
            n = inner
    if n.type != 'field_expression':
        return None
    obj = n.child_by_field_name('argument')
    if obj is None or obj.type != 'identifier':
        return None
    return node_text(obj, source)


# ---------------------------------------------------------------------------
# Alias root tracking (alias analysis Steps 4–5)
# ---------------------------------------------------------------------------
#
# _WIRE_STRUCT_MIN_BYTES: {name: min_bytes} loaded from wire_structs/*.yaml.
# Used by Step 5 to determine whether a sizeof guard on one struct alias is
# large enough to also protect reads through a smaller-type alias of the same
# buffer.  0 means the size has not been verified (size comparison disabled).
#
# Note: dual-use types like smb2_hdr are NOT in _SERVER_RESPONSE_STRUCTS but
# their sizes may still be relevant for alias comparison; add them directly
# to smb2.yaml as response_structs entries with 0 if needed, or hard-code a
# supplemental dict here.  For now the YAML provides the SMBv2 sizes.

# Null-like initializer texts that indicate a variable has no meaningful root.
_NULL_ROOTS = frozenset({'NULL', '0', '(void *)0', '(void*)0', '((void *)0)',
                         'ERR_PTR(-EINVAL)', 'ERR_PTR(-EIO)'})


def _peel_casts(node):
    """
    Strip cast_expression and parenthesized_expression wrappers from node,
    returning the innermost non-wrapper node.  Used to find the root
    expression a pointer was cast from.
    """
    n = node
    while n is not None:
        if n.type == 'cast_expression':
            inner = n.child_by_field_name('value')
            if inner is None:
                break
            n = inner
        elif n.type == 'parenthesized_expression':
            inner = next(
                (c for c in n.children if c.type not in ('(', ')')), None
            )
            if inner is None:
                break
            n = inner
        else:
            break
    return n


def _alias_roots(fn_body, source):
    """
    Return {var_name: frozenset_of_root_texts} for struct pointer locals.

    Tracks both init_declarator (Step 4) and assignment_expression (Step 5)
    roots.  Null-like initializers ('NULL', '0', …) are filtered out because
    they convey no buffer provenance.

    Two variables are aliases iff their root sets share at least one element.

    Examples:
        struct smb2_read_rsp *rsp  = (struct smb2_read_rsp *)buf;
        struct smb2_read_rsp *rsp2 = (struct smb2_read_rsp *)buf;
        → {'rsp': frozenset({'buf'}), 'rsp2': frozenset({'buf'})}

        struct smb2_read_rsp *rsp = NULL;          # init: filtered out
        rsp = (struct smb2_read_rsp *)iov_base;    # assign: captured
        → {'rsp': frozenset({'iov_base'})}
    """
    roots: dict[str, set] = {}

    def _add(var, rhs_node):
        root = _peel_casts(rhs_node)
        if root is None:
            return
        rt = node_text(root, source).strip()
        if rt and rt not in _NULL_ROOTS:
            roots.setdefault(var, set()).add(rt)

    for node in _walk(fn_body):
        if node.type == 'declaration':
            for child in node.children:
                if child.type != 'init_declarator' or len(child.children) < 3:
                    continue
                decl = child.children[0]
                if decl.type != 'pointer_declarator':
                    continue
                ident = next(
                    (node_text(n, source) for n in _walk(decl) if n.type == 'identifier'),
                    None,
                )
                if ident:
                    _add(ident, child.children[2])

        elif node.type == 'assignment_expression':
            lhs = node.child_by_field_name('left')
            rhs = node.child_by_field_name('right')
            if lhs is not None and rhs is not None and lhs.type == 'identifier':
                _add(node_text(lhs, source), rhs)

    return {v: frozenset(rs) for v, rs in roots.items()}


# ---------------------------------------------------------------------------
# Expression taint analysis helpers
# ---------------------------------------------------------------------------

def _node_has_taint_source_call(node, source):
    """Return the first TAINT_SOURCES function name found in node, or None."""
    for n in _walk(node):
        if n.type != 'call_expression':
            continue
        fn_id = next((c for c in n.children if c.type == 'identifier'), None)
        if fn_id:
            name = node_text(fn_id, source)
            if name in TAINT_SOURCES:
                return name
    return None


def _node_references_tainted_var(node, source, tainted):
    """Return first tainted variable name found in node's identifiers, or None."""
    for n in _walk(node):
        if n.type == 'identifier':
            name = node_text(n, source)
            if name in tainted:
                return name
    return None


def _rhs_has_additive_arith(rhs_node):
    """
    Return True if rhs_node contains additive arithmetic (+ or - as a binary
    operator).  Uses the AST to avoid false positives from '->' member access,
    '--' decrement, unary '-', and similar constructs that contain the '-'
    character but are not pointer arithmetic.
    """
    for n in _walk(rhs_node):
        if n.type == 'binary_expression':
            if any(c.type in ('+', '-') for c in n.children):
                return True
    return False


# Compound assignment operators.  `acc op= rhs` is `acc = acc op rhs`, so the
# LHS keeps any taint it already carried and additionally picks up the RHS's —
# a merge, not a replace.  Size accumulation in kernel protocol parsers is
# written this way almost exclusively.
_COMPOUND_ASSIGN_OPS = frozenset({
    '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=',
})


def _merged_kind(lhs_var, prev, assign_op, var_widths):
    """
    Classify the LHS of a compound assignment as 'value' or 'pointer'.

    Unlike the plain-'=' case there is no RHS shape to read the answer off:
    `p += n` and `acc += n` are the same expression.  Membership in var_widths
    is authoritative (it is built from scalar integer declarations and skips
    pointer declarators); failing that, an existing classification wins, and
    only `+=`/`-=` on an otherwise-unknown name is guessed as pointer walking.
    """
    if lhs_var in var_widths:
        return 'value'
    if prev:
        return prev['kind']
    return 'pointer' if assign_op in ('+=', '-=') else 'value'


def _extract_lhs_var(assign_node, source):
    """
    Extract the variable name from the left-hand side of an assignment or
    init_declarator.  Returns None for complex LHS patterns (struct member, etc.).
    """
    # assignment_expression: [lhs, op, rhs]
    if assign_node.type == 'assignment_expression':
        lhs = assign_node.children[0]
        if lhs.type == 'identifier':
            return node_text(lhs, source)
        # Ignore struct member assignments — we don't track field-level taint
        return None
    # init_declarator: [declarator, '=', initializer]
    if assign_node.type == 'init_declarator':
        decl = assign_node.children[0]
        if decl.type == 'identifier':
            return node_text(decl, source)
        # pointer_declarator: *var = ...
        if decl.type == 'pointer_declarator':
            ident = next((c for c in decl.children if c.type == 'identifier'), None)
            if ident:
                return node_text(ident, source)
    return None


def _arg_nodes(call_node):
    """Return the non-punctuation argument nodes for a call_expression."""
    arg_list = next(
        (c for c in call_node.children if c.type == 'argument_list'), None
    )
    if not arg_list:
        return []
    return [c for c in arg_list.children if c.type not in ('(', ')', ',')]


def _find_overflow_in_size_arg(arg_node, source, tainted):
    """
    Detect integer overflow risk in a size/length argument.

    Checks whether the argument is a top-level binary * or + expression
    where at least one operand carries taint — without a safe overflow
    wrapper (_SAFE_SIZE_HELPERS) guarding the expression.

    Only examines the outermost binary expression (unwrapping one layer of
    parens/casts) to avoid multiple findings for chains like a * b * c.

    Returns a list with at most one dict:
        {'op', 'lhs_text', 'rhs_text', 'taint_source', 'tainted_var',
         'taint_line', 'taint_kind'}
    or [] if no overflow risk is found.
    """
    def _is_safe_call(node):
        if node.type != 'call_expression':
            return False
        fn_id = next((c for c in node.children if c.type == 'identifier'), None)
        return fn_id is not None and node_text(fn_id, source) in _SAFE_SIZE_HELPERS

    # If the whole arg is a safe helper, bail immediately.
    if _is_safe_call(arg_node):
        return []

    # Unwrap one layer of parentheses or cast to find the binary expression.
    target = arg_node
    if arg_node.type in ('parenthesized_expression', 'cast_expression'):
        for child in arg_node.children:
            if child.type == 'binary_expression':
                target = child
                break

    if target.type != 'binary_expression':
        return []

    op_types = {c.type for c in target.children}
    if '*' not in op_types and '+' not in op_types:
        return []
    op = '*' if '*' in op_types else '+'

    lhs = target.children[0]
    rhs = target.children[-1]

    # If either operand is itself a safe helper, the expression is protected.
    if _is_safe_call(lhs) or _is_safe_call(rhs):
        return []

    # Find taint in either operand.
    taint_src = tainted_var = taint_line_v = None
    taint_kind = 'value'
    for side in (lhs, rhs):
        src = _node_has_taint_source_call(side, source)
        if src:
            taint_src, tainted_var = src, node_text(side, source)[:60]
            taint_line_v = target.start_point[0] + 1
            break
        ref = _node_references_tainted_var(side, source, tainted)
        if ref:
            taint_src = tainted[ref]['source_fn']
            tainted_var = ref
            taint_line_v = tainted[ref]['line']
            taint_kind = tainted[ref]['kind']
            break

    if not taint_src:
        return []

    return [{
        'op':          op,
        'lhs_text':    node_text(lhs, source)[:60],
        'rhs_text':    node_text(rhs, source)[:60],
        'taint_source': taint_src,
        'tainted_var': tainted_var,
        'taint_line':  taint_line_v,
        'taint_kind':  taint_kind,
    }]


def _collect_tainted_args(args, source, tainted, call_line):
    """
    Return {arg_idx: taint_info} for arguments that carry taint.
    taint_info: {'var', 'source_fn', 'line', 'kind'}
    """
    result = {}
    for i, arg in enumerate(args):
        src = _node_has_taint_source_call(arg, source)
        if src:
            result[i] = {
                'var': node_text(arg, source)[:60],
                'source_fn': src,
                'line': call_line,
                'kind': 'value',
            }
        else:
            ref = _node_references_tainted_var(arg, source, tainted)
            if ref:
                info = tainted[ref]
                result[i] = {
                    'var': ref,
                    'source_fn': info['source_fn'],
                    'line': info['line'],
                    'kind': info['kind'],
                }
    return result


# ---------------------------------------------------------------------------
# Guard / check detection
# ---------------------------------------------------------------------------

_GUARD_CMP_OPS   = frozenset({'<', '<=', '>', '>=', '==', '!='})
_GUARD_TERM_STMTS = frozenset({
    'return_statement', 'goto_statement', 'break_statement', 'continue_statement',
})
_GUARD_TERM_CALLS = frozenset({
    'BUG', 'BUG_ON', 'BUG_ON_NULL', 'panic',
    'WARN', 'WARN_ON', 'WARN_ON_ONCE',
})

# Which end of the variable's range a comparison pins, when the variable is the
# left operand and the condition is true.  `i > 7` true means i is large, so it
# is a floor; the early-exit form `if (i > 7) return;` inverts it to a ceiling.
_BOUND_FOR_LEFT = {'<': 'upper', '<=': 'upper', '>': 'lower', '>=': 'lower'}
_FLIP = {'upper': 'lower', 'lower': 'upper'}

_ARITH_OPS = frozenset({'+', '-', '*', '<<'})

_SIGNED_TYPES = frozenset({
    's8', '__s8', 's16', '__s16', 's32', '__s32', 's64', '__s64',
    'int8_t', 'int16_t', 'int32_t', 'int64_t',
    'short', 'short int', 'int', 'long', 'long int', 'long long',
    'signed', 'signed char', 'signed short', 'signed int', 'signed long',
    'ssize_t', 'ptrdiff_t', 'loff_t',
})

_UNSIGNED_TYPES = frozenset({
    'u8', '__u8', 'u16', '__u16', 'u32', '__u32', 'u64', '__u64',
    'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t',
    'unsigned', 'unsigned char', 'unsigned short', 'unsigned int',
    'unsigned long', 'unsigned long long', 'size_t',
    '__le16', '__le32', '__le64', '__be16', '__be32', '__be64',
})

# Helpers whose return value cannot be negative.  A signed local fed only by
# these needs no floor, however it was declared — `int len = strnlen(p, n);`
# is the dominant shape, and without this every `if (len >= n) return;` in the
# tree reports upper-bound-only-signed.  strscpy() and friends are absent on
# purpose: they return -E2BIG.
_NONNEG_CALLS = frozenset({
    'strlen', 'strnlen', 'ARRAY_SIZE', 'strcspn', 'strspn',
})

# found=False carries a kind explaining *why* the guard that is present does not
# count, which is more actionable than the bare "unguarded" it replaces.
Guard = namedtuple('Guard', 'found kind')

_NO_GUARD = Guard(False, '')
_GUARDED  = Guard(True, 'bounded')

# Macros that cap a variable from above (min/min_t) or from both sides
# (clamp/clamp_val/clamp_t).  An assignment V = min(V, LIMIT) is treated as
# an upper-bound guard on V, exactly as if (V > LIMIT) V = LIMIT were written.
_CEILING_MACROS = frozenset({'min', 'min_t', 'clamp', 'clamp_val', 'clamp_t'})
_CLAMP_MACROS   = frozenset({'clamp', 'clamp_val', 'clamp_t'})

# ---------------------------------------------------------------------------
# Category J: server-supplied transfer count → scalar output pointer parameter
# ---------------------------------------------------------------------------

# C type names (without qualifiers) that represent simple scalar integers.
# Used to identify output parameters whose pointed-to value is a transfer count.
_J_SCALAR_TYPES = frozenset({
    'int', 'unsigned int', 'unsigned',
    'u8', 'u16', 'u32', 'u64',
    's8', 's16', 's32', 's64',
    'size_t', 'ssize_t', 'loff_t',
    '__u16', '__u32', '__u64',
    '__kernel_size_t',
})


def _scalar_ptr_params(fn_body, source):
    """
    Return the set of parameter names that are single-level pointers to scalar
    integer types — the kind used as output 'bytes transferred' parameters.

    E.g.:  `unsigned int *nbytes`  → 'nbytes'
           `char **buf`            → excluded (double pointer)
           `struct foo *p`         → excluded (struct pointer)
    """
    result = set()
    fn_node = fn_body.parent
    if fn_node is None or fn_node.type != 'function_definition':
        return result
    declarator = fn_node.child_by_field_name('declarator')
    if declarator is None:
        return result
    params_node = declarator.child_by_field_name('parameters')
    if params_node is None:
        return result
    for child in params_node.children:
        if child.type != 'parameter_declaration':
            continue
        type_node = child.child_by_field_name('type')
        decl_node = child.child_by_field_name('declarator')
        if type_node is None or decl_node is None:
            continue
        # Strip qualifiers to get the base type name.
        type_text = node_text(type_node, source).strip()
        type_text = re.sub(r'\b(const|volatile|unsigned|signed)\b', '', type_text).strip()
        if type_text not in _J_SCALAR_TYPES:
            continue
        decl_text = node_text(decl_node, source).strip()
        # Single-level pointer only: `*var`, not `**var`.
        if not decl_text.startswith('*') or decl_text.startswith('**'):
            continue
        var_name = decl_text[1:].strip()
        if var_name:
            result.add(var_name)
    return result

def _rhs_is_self_minus(rhs, lhs_var, source):
    """
    True when rhs is a binary subtraction whose minuend contains lhs_var:
        lhs_var - expr   (the LHS variable minus something)

    Used to detect `remaining = remaining - len` as the non-compound form of
    `remaining -= len`.  The right operand is not checked here — the caller
    already verified via `ref` that it references a tainted variable.

    Cast wrappers on the minuend (`(unsigned)remaining - len`) are handled
    naturally because _names_in_operand descends through cast_expression.
    """
    if rhs is None or rhs.type != 'binary_expression' or len(rhs.children) < 3:
        return False
    if rhs.children[1].type != '-':
        return False
    return lhs_var in _names_in_operand(rhs.children[0], source)


def _enclosing_loop(node, fn_body):
    """
    Return the nearest enclosing while/for/do_statement ancestor of `node`,
    or None if `node` is not inside any loop within `fn_body`.
    """
    n = node.parent
    while n is not None and n.id != fn_body.id:
        if n.type in ('while_statement', 'for_statement', 'do_statement'):
            return n
        n = n.parent
    return None


def _find_underflow_guard(fn_body, minuend_var, subtrahend_var, line_lo, line_hi, source):
    """
    Return Guard(True, 'cross-var') if there is a guard between line_lo and
    line_hi that proves subtrahend_var <= minuend_var, so that
    `minuend_var -= subtrahend_var` cannot underflow unsigned.

    Valid guards are relational comparisons involving BOTH variables on opposite
    sides of an inequality, with control flow that makes the fallthrough (or
    body) safe:
      if (subtrahend > minuend)  <exit>  → fallthrough: sub <= min  ✓
      if (subtrahend >= minuend) <exit>  → fallthrough: sub < min   ✓
      if (minuend < subtrahend)  <exit>  → fallthrough: min >= sub  ✓
      if (minuend <= subtrahend) <exit>  → fallthrough: min > sub   ✓
      if (minuend >= subtrahend) { ... } → body: min >= sub         ✓
      if (subtrahend <= minuend) { ... } → body: sub <= min         ✓
    while/for loop conditions are also credited when line_hi is in the body.

    Staleness: a cross-variable guard is discarded when either minuend_var
    or subtrahend_var is freshly re-assigned (via plain `=`) between the
    guard statement and the subtraction — the proof no longer applies to
    the new value.  Compound `-=`/`+=` transforms are not fresh writes.
    """
    labels    = None
    fresh_sub = None   # _fresh_writes for subtrahend_var, built lazily
    fresh_min = None   # _fresh_writes for minuend_var, built lazily

    for node in _walk(fn_body):
        if node.type not in ('if_statement', 'while_statement', 'for_statement'):
            continue
        stmt_line = node.start_point[0] + 1
        if stmt_line <= line_lo or stmt_line >= line_hi:
            continue

        cond = node.child_by_field_name('condition')
        if cond is None:
            continue

        # Scan the condition for a cross-variable comparison.
        guard_valid = False
        for n in _walk(cond):
            if n.type != 'binary_expression' or len(n.children) < 3:
                continue
            op = n.children[1].type
            if op not in _GUARD_CMP_OPS:
                continue
            left, right = n.children[0], n.children[2]
            left_names  = _names_compared(left,  source)
            right_names = _names_compared(right, source)

            sub_on_left  = subtrahend_var in left_names
            min_on_right = minuend_var    in right_names
            min_on_left  = minuend_var    in left_names
            sub_on_right = subtrahend_var in right_names

            # Both variables must appear on opposite sides.
            if not ((sub_on_left and min_on_right) or (min_on_left and sub_on_right)):
                continue

            # Determine control flow: early exit or body-encloses line_hi.
            if node.type == 'if_statement':
                consequence = node.child_by_field_name('consequence')
                alternative = node.child_by_field_name('alternative')
                if labels is None:
                    labels = _label_lines(fn_body, source)
                early = ((consequence is not None
                          and _has_terminal(consequence, source, labels, line_hi))
                         or (alternative is not None
                             and _has_terminal(alternative, source, labels, line_hi)))
                encloses = any(b is not None
                               and b.start_point[0] + 1 <= line_hi <= b.end_point[0] + 1
                               for b in (consequence, alternative))
                if not (early or encloses):
                    continue
            else:
                # while_statement / for_statement: guard applies when sink is in body.
                body = node.child_by_field_name('body')
                if body is None:
                    continue
                if not (body.start_point[0] + 1 <= line_hi <= body.end_point[0] + 1):
                    continue
                early    = False
                encloses = True

            if not _dominates(node, fn_body, line_hi):
                continue

            # Check that direction + control-flow prove subtrahend <= minuend.
            if sub_on_left and min_on_right:
                # sub OP min — early exit on `sub > min` leaves `sub <= min`.
                if early    and op in ('>', '>='):
                    guard_valid = True; break
                # `if (sub < min) { remaining -= ...; }` — body has sub < min.
                if encloses and op in ('<', '<='):
                    guard_valid = True; break
            if min_on_left and sub_on_right:
                # min OP sub — early exit on `min < sub` leaves `min >= sub`.
                if early    and op in ('<', '<='):
                    guard_valid = True; break
                # `if (min >= sub) { remaining -= ...; }` — body has min >= sub.
                if encloses and op in ('>', '>='):
                    guard_valid = True; break

        if not guard_valid:
            continue

        # Staleness check: a plain `=` write to either variable between this
        # guard and the subtraction means the proved relationship no longer
        # holds for the value that actually reaches the sink.
        if labels is None:
            labels = _label_lines(fn_body, source)
        if fresh_sub is None:
            fresh_sub = _fresh_writes(fn_body, {subtrahend_var}, source)
        if fresh_min is None:
            fresh_min = _fresh_writes(fn_body, {minuend_var}, source)
        stale = (
            any(stmt_line < wline < line_hi
                and _write_reaches(w, fn_body, line_hi, {subtrahend_var}, source, labels)
                for wline, w in fresh_sub)
            or any(stmt_line < wline < line_hi
                   and _write_reaches(w, fn_body, line_hi, {minuend_var}, source, labels)
                   for wline, w in fresh_min)
        )
        if stale:
            continue

        return Guard(True, 'cross-var')

    # Second pass: `subtrahend_var = min(subtrahend_var, minuend_var)` or
    # `subtrahend_var = min_t(T, minuend_var, ...)` between line_lo and line_hi.
    # Either form proves subtrahend_var <= minuend_var at the subtraction point.
    # This handles patterns like:
    #   length = min_t(unsigned int, inlen, PAGE_SIZE - offset);
    #   inlen -= length;   /* safe: length ≤ inlen by construction */
    # Covers both plain assignment and declaration with initializer.
    for node in _walk(fn_body):
        if node.type == 'assignment_expression':
            if node_text(node.children[1], source) != '=':
                continue
            lhs_n = node.child_by_field_name('left')
            rhs_n = node.child_by_field_name('right')
        elif node.type == 'init_declarator':
            lhs_n = node.child_by_field_name('declarator')
            rhs_n = node.child_by_field_name('value')
        else:
            continue
        if lhs_n is None or node_text(lhs_n, source) != subtrahend_var:
            continue
        stmt_line = node.start_point[0] + 1
        # Include line_lo: when `step = min_t(len, remaining)` is the taint source,
        # the min-cap and the taint originate at the same line.
        if not (line_lo <= stmt_line < line_hi):
            continue
        if rhs_n is None or rhs_n.type != 'call_expression':
            continue
        fn_n = rhs_n.child_by_field_name('function')
        if fn_n is None or node_text(fn_n, source) not in _CEILING_MACROS:
            continue
        # minuend_var must appear as one of the min/min_t arguments.
        if not any(minuend_var in _names_in(a, source) for a in _arg_nodes(rhs_n)):
            continue
        if not _dominates(node, fn_body, line_hi):
            continue
        # Staleness: minuend_var freshly re-assigned after the cap invalidates the proof.
        if labels is None:
            labels = _label_lines(fn_body, source)
        if fresh_min is None:
            fresh_min = _fresh_writes(fn_body, {minuend_var}, source)
        if any(stmt_line < wline < line_hi
               and _write_reaches(w, fn_body, line_hi, {minuend_var}, source, labels)
               for wline, w in fresh_min):
            continue
        return Guard(True, 'min-cap')

    return _NO_GUARD


# Guard macros that are called as standalone expression statements (not inside
# an if_statement condition) and implicitly bound one of their arguments from
# above by checking that it fits within a buffer before an error exit.
#
# Maps macro name → 0-based index of the size/count argument that gets bounded.
#
# Example — Ceph: ceph_decode_need(&p, end, n, bad)
#   expands to `if (!ceph_has_room(p, end, n)) goto bad;`
#   fall-through guarantees n <= remaining buffer bytes → upper bound on n.
_TAINT_GUARD_MACRO_SIZE_ARG = {
    'ceph_decode_need': 2,   # (p, end, n, bad) — arg 2 is the size, upper-bounded
}


def _build_local_signed(fn_body, source):
    """
    Integer locals declared with a signed type.  Capping such a variable from
    above leaves the negative half open, and a subscript or length that consumes
    it converts to size_t.

    Bare `char` is left out: its signedness is arch-dependent (signed on x86,
    unsigned on arm64), so neither answer is right tree-wide.  Names declared
    twice with conflicting signedness are dropped, as in `_build_local_widths`.
    """
    seen = {}
    for n in _walk(fn_body):
        if n.type != 'declaration':
            continue
        type_node = n.child_by_field_name('type')
        if type_node is None:
            continue
        is_signed = node_text(type_node, source).strip() in _SIGNED_TYPES
        for child in n.children:
            decl = child.children[0] if (child.type == 'init_declarator'
                                         and child.children) else child
            if decl is None or decl.type != 'identifier':
                continue
            seen.setdefault(node_text(decl, source), set()).add(is_signed)
    widths = _build_local_widths(fn_body, source)
    unsigned = _build_local_unsigned(fn_body, source)
    return {name for name, vals in seen.items()
            if vals == {True}
            and not _only_nonneg_sources(fn_body, name, source,
                                         widths.get(name), unsigned)}


def _build_param_signed(fn_body, source):
    """
    Names of plain scalar function parameters declared with a signed type.

    Companion to _build_local_signed, which only scans `declaration` nodes
    inside the function body.  Parameters live in the function definition's
    parameter list (`parameter_declaration` nodes), so they are invisible to
    _build_local_signed.  This matters for Cat R: `loff_t len` and `ssize_t n`
    parameters should be excluded from Cat R's firing condition just like signed
    locals are.

    Only plain (non-pointer, non-array) parameters are included; pointer
    parameters (`loff_t *off`) are excluded because the pointer itself is not a
    candidate for the `-=` minuend.
    """
    result = set()
    fn_node = fn_body.parent
    if fn_node is None or fn_node.type != 'function_definition':
        return result
    declarator = fn_node.child_by_field_name('declarator')
    if declarator is None:
        return result
    params_node = declarator.child_by_field_name('parameters')
    if params_node is None:
        return result
    for child in params_node.children:
        if child.type != 'parameter_declaration':
            continue
        type_node = child.child_by_field_name('type')
        decl_node = child.child_by_field_name('declarator')
        if type_node is None or decl_node is None:
            continue
        # Plain scalar only: `identifier`, not `pointer_declarator` or arrays.
        if decl_node.type != 'identifier':
            continue
        if node_text(type_node, source).strip() in _SIGNED_TYPES:
            result.add(node_text(decl_node, source))
    return result


def _build_local_unsigned(fn_body, source):
    """{name: bit width} for integer locals declared with an unsigned type."""
    out, conflict = {}, set()
    for n in _walk(fn_body):
        if n.type != 'declaration':
            continue
        type_node = n.child_by_field_name('type')
        if type_node is None:
            continue
        t = node_text(type_node, source).strip()
        if t not in _UNSIGNED_TYPES:
            continue
        w = _get_type_width(t)
        if w is None:
            continue
        for child in n.children:
            decl = child.children[0] if (child.type == 'init_declarator'
                                         and child.children) else child
            if decl is None or decl.type != 'identifier':
                continue
            nm = node_text(decl, source)
            if out.get(nm, w) != w:
                conflict.add(nm)
            out[nm] = w
    for nm in conflict:
        out.pop(nm, None)
    return out


def _max_bits(node, source, unsigned, budget):
    """
    Upper bound on how many bits the expression's value can occupy, or None
    when nothing local settles it.  Only the shapes that actually produce
    provably non-negative values in parsers are modelled — a 16-bit field
    widened into an int, a mask, a right shift of an unsigned.
    """
    if node is None:
        return None
    t = node.type
    if t == 'parenthesized_expression':
        inner = [c for c in node.children if c.is_named]
        return _max_bits(inner[0], source, unsigned, budget) if inner else None
    if t == 'sizeof_expression':
        return 16
    if t == 'number_literal':
        try:
            return int(node_text(node, source).rstrip('uUlL'), 0).bit_length()
        except ValueError:
            return None
    if t == 'identifier':
        return unsigned.get(node_text(node, source))
    if t == 'cast_expression':
        ct = node.child_by_field_name('type')
        cw = _get_type_width(node_text(ct, source)) if ct is not None else None
        if ct is not None and node_text(ct, source).strip() in _UNSIGNED_TYPES:
            return cw
        return None
    if t == 'call_expression':
        fname = node_text(node.child_by_field_name('function'), source)
        if fname in _NONNEG_CALLS:
            return budget           # accepted by fiat, as before
        return TAINT_SOURCE_WIDTHS.get(fname)
    if t == 'binary_expression' and len(node.children) >= 3:
        op = node_text(node.children[1], source)
        lhs = _max_bits(node.children[0], source, unsigned, budget)
        rhs = _max_bits(node.children[2], source, unsigned, budget)
        if op == '&':
            vals = [v for v in (lhs, rhs) if v is not None]
            return min(vals) if vals else None
        if op == '>>':
            try:
                shift = int(node_text(node.children[2], source).rstrip('uUlL'), 0)
            except ValueError:
                return None
            return max(0, lhs - shift) if lhs is not None else None
        if op in ('|', '^'):
            return max(lhs, rhs) if (lhs is not None and rhs is not None) else None
    return None


def _only_nonneg_sources(fn_body, name, source, width=None, unsigned=None):
    """
    True if every value `name` takes in this body provably clears the sign bit.
    A compound assignment or a ++/-- disqualifies it: `len -= hdr` reopens the
    negative half regardless of where len started.

    With the declared width known, an expression qualifies when its range fits
    in width-1 bits, which is what makes `int pin = le16_to_cpu(...)` and
    `int length = type_len >> 8` (u32) safe.  Just under half of this rule's
    tree-wide hits were one of those two.  Without a width only the
    _NONNEG_CALLS/sizeof forms qualify.
    """
    budget = None if width is None else width - 1
    unsigned = unsigned or {}
    found_one = False
    for n in _walk(fn_body):
        if n.type == 'update_expression':
            if _names_in(n, source) == {name}:
                return False
            continue
        if n.type == 'init_declarator':
            decl, rhs = n.child_by_field_name('declarator'), n.child_by_field_name('value')
        elif n.type == 'assignment_expression':
            decl, rhs = n.child_by_field_name('left'), n.child_by_field_name('right')
            if node_text(n.children[1], source) != '=':
                if decl is not None and node_text(decl, source) == name:
                    return False
                continue
        else:
            continue
        if decl is None or rhs is None or node_text(decl, source) != name:
            continue
        if budget is None:
            if not (rhs.type == 'sizeof_expression'
                    or (rhs.type == 'call_expression'
                        and node_text(rhs.child_by_field_name('function'), source)
                            in _NONNEG_CALLS)):
                return False
        else:
            bits = _max_bits(rhs, source, unsigned, budget)
            if bits is None or bits > budget:
                return False
        found_one = True
    return found_one


def _names_in(node, source):
    return {node_text(n, source) for n in _walk(node) if n.type == 'identifier'}


_OPERAND_SKIP  = frozenset({'argument_list'})
_COMPARED_SKIP = frozenset({'argument_list', 'sizeof_expression'})


def _walk_operand(node, skip=_OPERAND_SKIP):
    """
    _walk without descending into call arguments.  A variable handed to a
    function is not what the enclosing comparison compares: `memcmp(a, p, n)
    == 0` tests memcmp's result, so crediting it as a bounds check on `p` is
    what `if (memcmp(ea_name, temp_ptr, name_len) == 0)` did in CIFSSMBQAllEAs.
    Conditions wrapped in `unlikely()`/`WARN_ON()` are unaffected — the
    comparison is found by the caller's full walk, and only its operands come
    through here.
    """
    if node.type in skip:
        return
    yield node
    for child in node.children:
        yield from _walk_operand(child, skip)


def _names_in_operand(node, source):
    return {node_text(n, source)
            for n in _walk_operand(node) if n.type == 'identifier'}


def _names_compared(node, source):
    """
    The names an operand actually constrains, which is narrower than the names
    it mentions in two ways.

    A variable reached only as the base of a field access is not constrained:
    `if (rsp->ByteCount < 8)` bounds the field, not the pointer a sink then
    offsets from — `ldm_frag_add()` gates `memcpy(f->data + VBLK_SIZE_HEAD +
    rec * size, ...)` on `rec >= f->num`, which says nothing about `f`.

    Neither is one reached only through `sizeof`, whose operand is evaluated
    for its type: `if (partoffset + sizeof(*part) > datasize)` in
    `mac_partition()` bounds `partoffset`, and `if (start >= end || (size_t)
    (end - start) < sizeof(*buf))` in `cifs_query_reparse_point()` bounds
    neither `start` nor `buf`.  `_g2_size_identifiers` drops these for the same
    reason.

    Kept separate from _names_in_operand so _in_arithmetic still sees
    `f->data + n` as an adjustment of `f`.
    """
    out = set()
    for n in _walk_operand(node, _COMPARED_SKIP):
        if n.type != 'identifier':
            continue
        p = n.parent
        if p is not None and p.type == 'field_expression':
            base = p.child_by_field_name('argument')
            if base is not None and base.id == n.id:
                continue
        out.add(node_text(n, source))
    return out


def _in_arithmetic(node, var_names, source):
    """True if any of var_names appears inside an additive/scaling expression."""
    if node is None:
        return False
    for n in _walk(node):
        if (n.type == 'binary_expression' and len(n.children) >= 3
                and n.children[1].type in _ARITH_OPS
                and (_names_in_operand(n, source) & var_names)):
            return True
    return False


def _has_unsigned_cast(node, source):
    for n in _walk(node):
        if n.type != 'cast_expression':
            continue
        t = n.child_by_field_name('type')
        if t is not None and node_text(t, source).strip() in _UNSIGNED_TYPES:
            return True
    return False


def _comparisons_on(cond, var_names, source):
    """
    Every relational comparison in `cond` that mentions one of var_names, as
    (op, var_is_left_operand, var_appears_in_arithmetic, cast_to_unsigned).
    """
    out = []
    for n in _walk(cond):
        if n.type != 'binary_expression' or len(n.children) < 3:
            continue
        op = n.children[1].type
        if op not in _GUARD_CMP_OPS:
            continue
        left, right = n.children[0], n.children[2]
        on_left = bool(_names_compared(left, source) & var_names)
        if not on_left and not (_names_compared(right, source) & var_names):
            continue
        side = left if on_left else right
        out.append((op, on_left,
                    _in_arithmetic(side, var_names, source),
                    _has_unsigned_cast(n, source)))
    return out


def _has_unary_not_on(cond, var_names, source):
    """
    True when the condition contains `!var` for any var in var_names.

    `if (!len) <exit>` establishes len != 0 on the fallthrough path —
    a lower-bound guard that prevents zero-step DoS (Cat K) and similar.
    Does not descend into call arguments (via _walk_operand), so
    `!foo(len)` does not credit `len`.
    """
    for n in _walk_operand(cond):
        if n.type != 'unary_expression':
            continue
        op_node = n.child_by_field_name('operator')
        if op_node is None or node_text(op_node, source) != '!':
            continue
        arg = n.child_by_field_name('argument')
        if arg is None:
            continue
        if _names_compared(arg, source) & var_names:
            return True
    return False


def _label_lines(fn_body, source):
    lines = {}
    for n in _walk(fn_body):
        if n.type == 'labeled_statement':
            lab = n.child_by_field_name('label')
            if lab is not None:
                lines.setdefault(node_text(lab, source), n.start_point[0] + 1)
    return lines


def _has_terminal(subtree, source, label_lines=None, line_hi=None):
    """
    Whether the branch leaves before reaching the use at line_hi.

    `goto` only qualifies if its label sits past the use.  cifs error handling
    is built on `goto out`, and the label is almost always below, but the
    backward-jump and fall-through-to-the-sink forms otherwise read as clean
    exits.  An unresolvable label is credited, keeping a parse gap from turning
    into a wave of findings.
    """
    for n in _walk(subtree):
        if n.type == 'goto_statement':
            if label_lines is None or line_hi is None:
                return True
            lab = n.child_by_field_name('label')
            target = label_lines.get(node_text(lab, source)) if lab is not None else None
            if target is None or target > line_hi:
                return True
            continue
        if n.type in _GUARD_TERM_STMTS:
            return True
        if n.type == 'call_expression':
            fn_id = next((c for c in n.children if c.type == 'identifier'), None)
            if fn_id and node_text(fn_id, source) in _GUARD_TERM_CALLS:
                return True
    return False


def _fresh_writes(fn_body, var_names, source):
    """
    [(line, node)] for writes that replace one of var_names with a value not
    derived from it.  A write that reads the variable is a transform the guard
    still describes: `len -= sizeof(*rp)` after `if (len < sizeof(*rp)) goto
    reject;` is the shape every length-counted protocol loop in the tree is
    built from, and the guard is exactly what makes the subtraction safe.
    `++`/`--` are transforms for the same reason.
    """
    out = []
    for n in _walk(fn_body):
        if n.type == 'assignment_expression':
            lhs = n.child_by_field_name('left')
            if lhs is None or node_text(lhs, source) not in var_names:
                continue
            if node_text(n.children[1], source) != '=':
                continue
            rhs = n.child_by_field_name('right')
        elif n.type == 'init_declarator':
            lhs = n.child_by_field_name('declarator')
            if lhs is None or node_text(lhs, source) not in var_names:
                continue
            rhs = n.child_by_field_name('value')
        else:
            continue
        if rhs is None or not (_names_in(rhs, source) & var_names):
            out.append((n.start_point[0] + 1, n))
    return out


def _write_reaches(node, fn_body, line_hi, var_names, source, labels):
    """
    Whether a write at `node` is still live at line_hi.

    A write in a branch the use is not in reaches it only by falling out of
    that branch, so a branch that leaves does not count.  Neither does one
    gated on a comparison of the same variable — `if (w_length >
    USB_COMP_EP0_BUFSIZ) w_length = USB_COMP_EP0_BUFSIZ;` re-establishes the
    bound instead of discarding it, which is how clamps are written.
    """
    n = node
    while n is not None and n.id != fn_body.id:
        p = n.parent
        if p is not None and p.type == 'if_statement' and any(
                b is not None and b.id == n.id
                for b in (p.child_by_field_name('consequence'),
                          p.child_by_field_name('alternative'))):
            if not (n.start_point[0] + 1 <= line_hi <= n.end_point[0] + 1):
                if _has_terminal(n, source, labels, line_hi):
                    return False
                cond = p.child_by_field_name('condition')
                if cond is not None and _comparisons_on(cond, var_names, source):
                    return False
        n = p
    return True


_BRANCHING = frozenset({'if_statement', 'switch_statement',
                        'for_statement', 'while_statement'})


def _dominates(guard, fn_body, line_hi):
    """
    Whether every branch the guard sits inside also contains line_hi.

    For structured C this is dominance, and it is the one place AST ancestry
    and dominance come apart for a guard that is otherwise credited: the guard
    runs on some path to the use but not on all of them.
    `nvme_auth_process_dhchap_challenge()` credits `} else if (dhvlen != 0) {
    return -EPROTO; }`, which runs only for the NULL DH group, against a
    `kmalloc(dhvlen)` below `skip_kpp:` that the other path reaches untested.
    A `do` body is not a branch — it always runs.
    """
    n = guard
    while n is not None and n.id != fn_body.id:
        p = n.parent
        if p is not None and p.type in _BRANCHING and not (
                n.start_point[0] + 1 <= line_hi <= n.end_point[0] + 1):
            return False
        n = p
    return True


def _enclosing_stmt(node, fn_body):
    """
    Nearest ancestor that is a statement in a block, as a dedup key.

    One bounds check placed before a statement covers every dereference in
    it, so `if (((compare_sids(&pntace->sid, &sid_unix_NFS_mode) == 0) ||
    (compare_sids(&pntace->sid, pownersid) == 0) || ...)))` in
    `set_chmod_dacl()` is one check site, not five.  A controlling statement's
    own body is separate, since it stops at the inner compound_statement.
    """
    n = node
    while n.parent is not None and n.parent.id != fn_body.id:
        if n.parent.type == 'compound_statement':
            break
        n = n.parent
    return n.id


def _kill_extent(node, fn_body):
    """
    Last line through which a redefinition at `node` replaces the old value.

    Outside the branch it sits in, the other path still reaches the sink
    carrying the taint, so `if (rare) len = 0;` must not clear `len` for code
    below the `if`.  A conditional expression always evaluates, so a write
    there is not branch-local.  Switch arms are not separated — a kill in one
    case is scoped to the whole switch body.
    """
    n = node
    while n is not None and n.id != fn_body.id:
        p = n.parent
        if p is not None and p.type in _BRANCHING:
            cond = p.child_by_field_name('condition')
            if cond is None or cond.id != n.id:
                return n.end_point[0] + 1
        n = p
    return fn_body.end_point[0] + 1


def _find_guards_between(fn_body, var_names, line_lo, line_hi, source,
                         signed_vars=frozenset(), sink_expr=None):
    """
    Whether a bounds check on any of var_names between line_lo and line_hi
    actually covers the use at line_hi.

    A candidate guard is an `if` in range whose condition relationally compares
    one of var_names, and which gates the use — either the branch exits
    (return/goto/break/continue/BUG/panic), or line_hi falls inside it.  Bare
    zero-tests do not qualify.

    Four ways a candidate can be present and still not answer the question:

    `does-not-dominate` — the guard sits inside a branch the use is not in, so
    some path reaches the use without running it.  See _dominates.

    `stale-redefinition` — the variable is given a fresh value between the
    guard and the use, so the guard describes a value that is gone.  See
    _fresh_writes and _write_reaches for what does not count.

    `covers-base-not-offset` — the sink applies arithmetic to the variable and
    no guard does.  `if (off > total) return;` followed by `data[off + 1]` is
    off by exactly the adjustment the guard never saw.

    `upper-bound-only-signed` — the variable is declared signed and every guard
    pins only its ceiling.  `if (i > 7) return;` then `table[i]` admits every
    negative value, which the subscript converts to size_t.  An unsigned
    variable needs no floor, so this applies to `signed_vars` alone; a cast to
    an unsigned type inside the comparison supplies both ends at once, which is
    the `(unsigned)i >= n` idiom.  `_build_local_signed` also withholds locals
    that only ever hold a non-negative call result, which is where nearly all of
    this rule's noise came from.

    Direction is read off the *falling-through* path, so early-exit conditions
    are inverted before classification: `if (i < 0) return;` establishes a
    floor, while `if (i < n) { use }` establishes a ceiling.
    """
    if not var_names:
        return _NO_GUARD

    adjusted = _in_arithmetic(sink_expr, var_names, source)
    bounds = set()
    found_any = False
    saw_stale = False
    saw_nondominating = False
    guard_saw_adjustment = False
    labels = None          # built on first candidate; most calls never need it
    writes = None

    for node in _walk(fn_body):
        if node.type not in ('if_statement', 'while_statement', 'for_statement'):
            continue
        stmt_line = node.start_point[0] + 1
        if stmt_line <= line_lo or stmt_line >= line_hi:
            continue

        cond = node.child_by_field_name('condition')
        if cond is None:
            continue
        cmps     = _comparisons_on(cond, var_names, source)
        uneg     = _has_unary_not_on(cond, var_names, source)
        if not cmps and not uneg:
            continue

        if node.type == 'if_statement':
            consequence = node.child_by_field_name('consequence')
            alternative = node.child_by_field_name('alternative')

            if labels is None:
                labels = _label_lines(fn_body, source)
            early = ((consequence is not None
                      and _has_terminal(consequence, source, labels, line_hi))
                     or (alternative is not None
                         and _has_terminal(alternative, source, labels, line_hi)))
            encloses = any(b is not None
                           and b.start_point[0] + 1 <= line_hi <= b.end_point[0] + 1
                           for b in (consequence, alternative))
            if not (early or encloses):
                continue
        else:
            # while_statement / for_statement: condition guards the loop body only.
            # `while (count < MAX) { use(count); }` — inside the body, `count <
            # MAX` holds on every iteration.  The sink must be inside the body;
            # the condition does NOT guard code that runs after the loop.
            # do_statement is excluded: its condition runs AFTER the first body
            # execution, so it cannot guard the body.
            body = node.child_by_field_name('body')
            if body is None:
                continue
            if not (body.start_point[0] + 1 <= line_hi <= body.end_point[0] + 1):
                continue
            early = False

        if not _dominates(node, fn_body, line_hi):
            saw_nondominating = True
            continue

        # Staleness is per candidate: an earlier guard can be discarded by a
        # write a later one still covers.
        if writes is None:
            writes = _fresh_writes(fn_body, var_names, source)
        if labels is None:
            labels = _label_lines(fn_body, source)
        if any(stmt_line < wline < line_hi
               and _write_reaches(w, fn_body, line_hi, var_names, source, labels)
               for wline, w in writes):
            saw_stale = True
            continue

        found_any = True
        for op, on_left, in_arith, unsigned_cast in cmps:
            if in_arith:
                guard_saw_adjustment = True
            if unsigned_cast:
                bounds |= {'upper', 'lower'}
                continue
            if op in ('==', '!='):
                # `if (i == K) { use }` and `if (i != K) return;` both leave one
                # value; the other pairings leave the range open.
                if (op == '==') != early:
                    bounds |= {'upper', 'lower'}
                continue
            direction = _BOUND_FOR_LEFT[op]
            if not on_left:
                direction = _FLIP[direction]
            bounds.add(_FLIP[direction] if early else direction)

        # `!var` with early exit → var != 0 on fallthrough → lower bound.
        # Credited only for early-exit if_statements; a `while (!done)` body
        # has var == 0 there, which is not a useful forward-path bound.
        if uneg and early:
            bounds.add('lower')

    # Second pass: ceiling-capping assignments — V = min(V, LIMIT),
    # V = min_t(type, V, LIMIT), V = clamp(V, lo, hi), etc.
    # Kernel code frequently caps a tainted value with min() instead of
    # an explicit if-guard; these are equivalent upper-bound guarantees.
    for node in _walk(fn_body):
        if node.type != 'assignment_expression':
            continue
        if node_text(node.children[1], source) != '=':
            continue
        lhs = node.child_by_field_name('left')
        if lhs is None or node_text(lhs, source) not in var_names:
            continue
        stmt_line = node.start_point[0] + 1
        if not (line_lo < stmt_line < line_hi):
            continue
        rhs = node.child_by_field_name('right')
        if rhs is None or rhs.type != 'call_expression':
            continue
        fn_node = rhs.child_by_field_name('function')
        if fn_node is None:
            continue
        cap_fn = node_text(fn_node, source)
        if cap_fn not in _CEILING_MACROS:
            continue
        if not _dominates(node, fn_body, line_hi):
            saw_nondominating = True
            continue
        if labels is None:
            labels = _label_lines(fn_body, source)
        if writes is None:
            writes = _fresh_writes(fn_body, var_names, source)
        if any(stmt_line < wline < line_hi
               and _write_reaches(w, fn_body, line_hi, var_names, source, labels)
               for wline, w in writes):
            saw_stale = True
            continue
        found_any = True
        if cap_fn in _CLAMP_MACROS:
            bounds |= {'upper', 'lower'}
        else:
            bounds.add('upper')

    # Third pass: standalone guard macro calls that imply an upper bound on a
    # specific argument without an explicit if_statement in the parsed source.
    #
    # ceph_decode_need(&p, end, n, bad) expands to an if+goto that bounds n to
    # the remaining buffer bytes, but tree-sitter only sees the call_expression.
    # When a var in var_names appears as the size argument, credit upper bound.
    for node in _walk(fn_body):
        if node.type != 'call_expression':
            continue
        stmt_line = node.start_point[0] + 1
        if not (line_lo < stmt_line < line_hi):
            continue
        fn_id = next((c for c in node.children if c.type == 'identifier'), None)
        if fn_id is None:
            continue
        size_arg_idx = _TAINT_GUARD_MACRO_SIZE_ARG.get(node_text(fn_id, source))
        if size_arg_idx is None:
            continue
        args = _arg_nodes(node)
        if size_arg_idx >= len(args):
            continue
        if not (_names_in(args[size_arg_idx], source) & var_names):
            continue
        if not _dominates(node, fn_body, line_hi):
            saw_nondominating = True
            continue
        if writes is None:
            writes = _fresh_writes(fn_body, var_names, source)
        if labels is None:
            labels = _label_lines(fn_body, source)
        if any(stmt_line < wline < line_hi
               and _write_reaches(w, fn_body, line_hi, var_names, source, labels)
               for wline, w in writes):
            saw_stale = True
            continue
        found_any = True
        bounds.add('upper')

    if not found_any:
        if saw_nondominating:
            return Guard(False, 'does-not-dominate')
        if saw_stale:
            return Guard(False, 'stale-redefinition')
        return _NO_GUARD
    if adjusted and not guard_saw_adjustment:
        return Guard(False, 'covers-base-not-offset')
    if bounds == {'upper'} and (var_names & signed_vars):
        return Guard(False, 'upper-bound-only-signed')
    return _GUARDED


def _find_string_guard(fn_body, var_name, line_lo, line_hi, source):
    """
    Return True if a safe bounded-length call (strnlen, memchr, memchr_inv)
    on var_name appears between line_lo and line_hi AND its return value is
    actually used.

    A bare `memchr(buf, 0, len);` whose parent is an expression_statement
    discards the return value and establishes no termination guarantee — the
    scanner would otherwise suppress real Cat D findings wherever the call
    appears as dead code or where the programmer called it without acting on
    the result.  Any other context (assigned, used in a condition, passed as
    an argument) means the result is at least in play.
    """
    for node in _walk(fn_body):
        if node.type != 'call_expression':
            continue
        call_line = node.start_point[0] + 1
        if call_line <= line_lo or call_line >= line_hi:
            continue
        fn_id = next((c for c in node.children if c.type == 'identifier'), None)
        if fn_id is None or node_text(fn_id, source) not in _STRING_SAFE_CALLS:
            continue
        args = _arg_nodes(node)
        if not args:
            continue
        # var_name must appear in the first argument (possibly through a cast)
        found = False
        for n in _walk(args[0]):
            if n.type == 'identifier' and node_text(n, source) == var_name:
                found = True
                break
        if not found:
            continue
        # The return value must not be discarded — a bare call in an
        # expression_statement is just noise.
        parent = node.parent
        if parent is not None and parent.type == 'expression_statement':
            continue
        return True
    return False


# ---------------------------------------------------------------------------
# Core taint walk (shared by intra and cross-function modes)
# ---------------------------------------------------------------------------

def _scan_body(fn_name, fn_body, source, filepath, initial_taint=None,
               var_type_map=None):
    """
    Core taint walk for one function body.

    initial_taint: optional {var_name: {'source_fn', 'line', 'kind'}} to pre-seed
        the taint state.  Used by cross-function Phase 1 (parameter simulation):
        treat a specific parameter as if it were tainted on entry.

    Returns:
        findings  — list of finding dicts (same schema as scan_function)
        call_events — list of {callee, line, call_snippet, tainted_args}
            for every call_expression that received at least one tainted argument.
            Used by cross-function Phase 2 to identify dangerous call sites.
    """
    tainted = dict(initial_taint) if initial_taint else {}
    killed = {}          # var -> (last line the kill covers, the taint it replaced)
    deref_seen = {}      # (tainted var, statement) -> the finding already emitted
    findings = []
    call_events = []

    # Pre-build integer width map for Cat H narrowing detection.
    var_widths = _build_local_widths(fn_body, source)
    signed_vars = _build_local_signed(fn_body, source) | _build_param_signed(fn_body, source)

    # Category J: scalar pointer parameters whose pointee value is set from
    # server-supplied data without adequate validation against the request size.
    # Identified once per function body; used in the assignment walk below.
    _j_scalar_ptr_params = _scalar_ptr_params(fn_body, source)

    for node in _walk(fn_body):

        # _walk is pre-order, so start lines are non-decreasing and a kill that
        # has gone out of scope can be retired here.
        if killed:
            line_now = node.start_point[0] + 1
            for var in [v for v, (end, _) in killed.items() if line_now > end]:
                tainted[var] = killed.pop(var)[1]

        # ── Category H: type-width narrowing in declarations ──
        # Handled here (on declaration, not init_declarator) so we have the
        # declared type of the LHS without needing a parent-node lookup.
        if node.type == 'declaration':
            type_node = node.child_by_field_name('type')
            if type_node is None:
                continue
            dest_type = node_text(type_node, source)
            dest_width = _get_type_width(dest_type)
            if dest_width is None:
                continue
            for child in node.children:
                if child.type != 'init_declarator' or len(child.children) < 3:
                    continue
                decl_node = child.children[0]
                if decl_node.type != 'identifier':
                    continue   # pointer declarator — skip
                dest_var = node_text(decl_node, source)
                rhs = child.children[2]
                line = child.start_point[0] + 1

                src_fn_h = _node_has_taint_source_call(rhs, source)
                src_width_h = TAINT_SOURCE_WIDTHS.get(src_fn_h) if src_fn_h else None
                ref_h = None
                if src_fn_h is None:
                    ref_h = _node_references_tainted_var(rhs, source, tainted)
                    if ref_h:
                        src_fn_h = tainted[ref_h]['source_fn']
                        src_width_h = tainted[ref_h].get('width')

                dest_signed = dest_type.strip() in _SIGNED_TYPES
                is_narrowing = bool(src_fn_h and src_width_h and src_width_h > dest_width)
                is_sign_conv = bool(src_fn_h and src_width_h
                                    and src_width_h == dest_width and dest_signed
                                    and dest_var not in _ERROR_CODE_VARS)
                if is_narrowing or is_sign_conv:
                    guard_vars = {ref_h} if ref_h else set()
                    taint_ln = tainted[ref_h]['line'] if ref_h else line
                    guarded_h = _find_guards_between(
                        fn_body, guard_vars, taint_ln, line, source,
                        signed_vars,
                    ) if guard_vars and taint_ln < line else _NO_GUARD
                    snippet = get_source_line(source, line)
                    role_h = 'narrowed_value' if is_narrowing else 'sign_conversion'
                    reason_h = (
                        f"{src_width_h}-bit value from {src_fn_h}() silently "
                        f"truncated to {dest_width}-bit {dest_type} in {dest_var!r}; "
                        f"a later bounds check on {dest_var!r} may pass even when "
                        f"the original value would not"
                    ) if is_narrowing else (
                        f"{src_width_h}-bit unsigned value from {src_fn_h}() stored "
                        f"in signed {dest_type} {dest_var!r}; values with the MSB "
                        f"set become negative, bypassing unsigned ceiling checks"
                    )
                    findings.append({
                        'function':        fn_name,
                        'file':            str(filepath),
                        'category':        'H',
                        'severity':        'medium',
                        'taint_source_fn': src_fn_h,
                        'tainted_var':     dest_var,
                        'taint_line':      line,
                        'taint_snippet':   snippet,
                        'sink_fn':         'narrowing_assignment',
                        'sink_line':       line,
                        'sink_snippet':    snippet,
                        'sink_arg_index':  0,
                        'sink_arg_role':   role_h,
                        'src_width':       src_width_h,
                        'dest_width':      dest_width,
                        'dest_type':       dest_type,
                        'possibly_guarded': guarded_h.found,
                        'guard_kind':       guarded_h.kind,
                        'reason':          reason_h,
                    })
            continue   # skip the rest of the loop body for declaration nodes

        # ── Taint source: direct assignment or init with taint source in RHS ──
        if node.type in ('assignment_expression', 'init_declarator'):
            children = node.children
            if len(children) < 3:
                continue
            assign_op = children[1].type
            is_merge = assign_op in _COMPOUND_ASSIGN_OPS
            if assign_op != '=' and not is_merge:
                continue
            rhs = children[2]

            # ── Category J: *out_param = server_supplied_count ──
            # Detect `*ptr = tainted_value` where ptr is a scalar pointer
            # parameter (e.g. `unsigned int *nbytes`).  The caller will use
            # the pointee value for file-position accounting or buffer sizing
            # without an additional validation, so the server can inflate it.
            if (node.type == 'assignment_expression'
                    and assign_op == '='
                    and _j_scalar_ptr_params):
                lhs_node = children[0]
                if (lhs_node.type == 'pointer_expression'
                        and lhs_node.children
                        and lhs_node.children[0].type == '*'):
                    deref_target = next(
                        (c for c in lhs_node.children if c.type == 'identifier'),
                        None,
                    )
                    if (deref_target is not None
                            and node_text(deref_target, source) in _j_scalar_ptr_params):
                        ref_j = _node_references_tainted_var(rhs, source, tainted)
                        src_j = _node_has_taint_source_call(rhs, source) if not ref_j else None
                        if ref_j or src_j:
                            j_line    = node.start_point[0] + 1
                            j_snippet = get_source_line(source, j_line)
                            tainted_j = ref_j or list(tainted.keys())[0] if tainted else '?'
                            taint_ln_j = tainted[ref_j]['line'] if ref_j else j_line
                            src_fn_j   = (tainted[ref_j]['source_fn'] if ref_j
                                          else src_j)
                            guard_j = _find_guards_between(
                                fn_body, {ref_j} if ref_j else set(),
                                taint_ln_j, j_line, source,
                            ) if ref_j and taint_ln_j < j_line else _NO_GUARD
                            out_param_j = node_text(deref_target, source)
                            findings.append({
                                'function':        fn_name,
                                'file':            str(filepath),
                                'category':        'J',
                                'severity':        'medium',
                                'taint_source_fn': src_fn_j,
                                'tainted_var':     ref_j or '?',
                                'taint_line':      taint_ln_j,
                                'taint_snippet':   get_source_line(source, taint_ln_j),
                                'sink_fn':         f'*{out_param_j} = ...',
                                'sink_line':       j_line,
                                'sink_lines':      [j_line],
                                'sink_snippet':    j_snippet,
                                'sink_arg_index':  0,
                                'sink_arg_role':   'transfer_count_output',
                                'possibly_guarded': guard_j.found,
                                'guard_kind':       guard_j.kind,
                                'propagation':     'intra',
                                'reason':          (
                                    f"server-supplied value {ref_j!r} "
                                    f"(from {src_fn_j}()) written to output "
                                    f"pointer *{out_param_j} without validation "
                                    f"against the original request size"
                                    if ref_j else
                                    f"server-supplied value from {src_fn_j}() "
                                    f"written directly to output pointer "
                                    f"*{out_param_j} without an intermediate "
                                    f"guard against the original request size"
                                ),
                            })

            lhs_var = _extract_lhs_var(node, source)
            if lhs_var is None:
                continue

            prev = tainted.get(lhs_var) if is_merge else None

            # An allocator hands back exactly as many valid bytes as it was
            # asked for, so however the size was chosen the pointer is in
            # bounds.  A server-chosen size is already Cat B at the call; left
            # to propagate, it makes every write into the fresh buffer look
            # like a server-controlled dereference.
            if not is_merge and _rhs_is_alloc(rhs, source):
                if lhs_var in tainted:
                    killed[lhs_var] = (_kill_extent(node, fn_body),
                                       tainted.pop(lhs_var))
                continue

            # Encoding-conversion functions that guarantee NUL-termination of
            # their output regardless of what the server sent.  strlen() on
            # the returned string is safe; Cat B/D findings based on its length
            # are false positives.
            if not is_merge and _rhs_is_nul_term_converter(rhs, source):
                if lhs_var in tainted:
                    killed[lhs_var] = (_kill_extent(node, fn_body),
                                       tainted.pop(lhs_var))
                continue

            src_fn = _node_has_taint_source_call(rhs, source)
            if src_fn:
                width = TAINT_SOURCE_WIDTHS.get(src_fn)
                if is_merge:
                    kind = _merged_kind(lhs_var, prev, assign_op, var_widths)
                    # The accumulator's own type bounds the value, not the
                    # source's; otherwise Cat H fires on every u16 += u32 read.
                    width = var_widths.get(lhs_var, width)
                else:
                    kind = 'pointer' if _rhs_has_additive_arith(rhs) else 'value'
                tainted[lhs_var] = {
                    # An already-tainted accumulator keeps its first contact
                    # with server data as the reported origin.
                    'source_fn': prev['source_fn'] if prev else src_fn,
                    'line': prev['line'] if prev else node.start_point[0] + 1,
                    'kind': kind,
                    'width': width,
                }
                killed.pop(lhs_var, None)
                # Cat H: assignment_expression narrowing (not init_declarator —
                # that case is handled in the declaration branch above).  A
                # compound assignment is an accumulation, not a truncating
                # store; its overflow belongs to the integer-wrap check, and
                # treating it as Cat H fires on every `u16 acc += le32_to_cpu()`.
                if (node.type == 'assignment_expression' and not is_merge
                        and lhs_var in var_widths):
                    dest_width_h = var_widths[lhs_var]
                    src_width_h = TAINT_SOURCE_WIDTHS.get(src_fn)
                    is_narrowing_h = bool(src_width_h and src_width_h > dest_width_h)
                    is_sign_conv_h = bool(src_width_h and src_width_h == dest_width_h
                                          and lhs_var in signed_vars
                                          and lhs_var not in _ERROR_CODE_VARS)
                    if is_narrowing_h or is_sign_conv_h:
                        line_h = node.start_point[0] + 1
                        snippet_h = get_source_line(source, line_h)
                        role_h = 'narrowed_value' if is_narrowing_h else 'sign_conversion'
                        reason_h = (
                            f"{src_width_h}-bit value from {src_fn}() silently "
                            f"truncated to {dest_width_h}-bit {lhs_var!r}; "
                            f"a later bounds check on {lhs_var!r} may pass even "
                            f"when the original value would not"
                        ) if is_narrowing_h else (
                            f"{src_width_h}-bit unsigned value from {src_fn}() stored "
                            f"in signed {lhs_var!r}; values with the MSB set become "
                            f"negative, bypassing unsigned ceiling checks"
                        )
                        findings.append({
                            'function':        fn_name,
                            'file':            str(filepath),
                            'category':        'H',
                            'severity':        'medium',
                            'taint_source_fn': src_fn,
                            'tainted_var':     lhs_var,
                            'taint_line':      line_h,
                            'taint_snippet':   snippet_h,
                            'sink_fn':         'narrowing_assignment',
                            'sink_line':       line_h,
                            'sink_snippet':    snippet_h,
                            'sink_arg_index':  0,
                            'sink_arg_role':   role_h,
                            'src_width':       src_width_h,
                            'dest_width':      dest_width_h,
                            'dest_type':       f'u{dest_width_h}',
                            'possibly_guarded': False,
                            'reason':          reason_h,
                        })
                continue

            # Provenance: bare field read from a known server-response struct.
            # u8 (and other fields without endian helpers) carry server-supplied
            # values that the endian-helper check above cannot detect.
            # Only applies to direct `ptr->field` (or cast thereof) where the
            # pointer's declared struct type is in _SERVER_RESPONSE_STRUCTS.
            if var_type_map and not is_merge:
                ptr_var = _field_expr_ptr(rhs, source)
                if ptr_var and _ptr_is_server_response(ptr_var, var_type_map):
                    struct_name = var_type_map[ptr_var]
                    tainted[lhs_var] = {
                        'source_fn': struct_name,
                        'line':      node.start_point[0] + 1,
                        'kind':      'value',
                        'width':     var_widths.get(lhs_var),
                    }
                    killed.pop(lhs_var, None)
                    continue

            ref = _node_references_tainted_var(rhs, source, tainted)

            # Reaching definitions: a plain assignment from a value derived
            # from neither a source nor the old value describes something else
            # entirely, so the taint it replaces must not follow it.  A
            # compound assignment keeps the old value, and `p->field = ...`
            # yields no lhs_var, so neither reaches here.
            if not ref and not is_merge and lhs_var in tainted:
                killed[lhs_var] = (_kill_extent(node, fn_body),
                                   tainted.pop(lhs_var))

            if ref:
                ref_kind = tainted[ref]['kind']
                width = tainted[ref].get('width')   # propagate source width
                if is_merge:
                    kind = _merged_kind(lhs_var, prev, assign_op, var_widths)
                    width = var_widths.get(lhs_var, width)
                else:
                    kind = 'pointer' if (
                        _rhs_has_additive_arith(rhs) or ref_kind == 'pointer'
                    ) else 'value'
                origin = prev or tainted[ref]
                # A field read from a tainted pointer (ea->field) is the taint
                # contact for the new variable — show that line, not the pointer's
                # origin.  Pointer-to-pointer propagation and plain value copies
                # keep the original source so callers see where server data entered.
                field_read = (not is_merge and ref_kind == 'pointer'
                              and rhs.type == 'field_expression')
                tainted[lhs_var] = {
                    'source_fn': origin['source_fn'],
                    'line': (node.start_point[0] + 1) if field_read else origin['line'],
                    'kind': kind,
                    'width': width,
                }
                # A retaint supersedes a pending kill; otherwise the restore at
                # the end of the branch would put the older taint back.
                killed.pop(lhs_var, None)
                # Cat H: narrowing or sign-conversion via tainted variable
                # (assignment_expression only; compound assignments excluded)
                if (node.type == 'assignment_expression' and not is_merge
                        and lhs_var in var_widths):
                    dest_width_h = var_widths[lhs_var]
                    src_width_h = tainted[ref].get('width')
                    is_narrowing_h = bool(src_width_h and src_width_h > dest_width_h)
                    is_sign_conv_h = bool(src_width_h and src_width_h == dest_width_h
                                          and lhs_var in signed_vars
                                          and lhs_var not in _ERROR_CODE_VARS)
                    if is_narrowing_h or is_sign_conv_h:
                        line_h = node.start_point[0] + 1
                        src_fn_h = tainted[ref]['source_fn']
                        snippet_h = get_source_line(source, line_h)
                        taint_ln_h = tainted[ref]['line']
                        guarded_h = _find_guards_between(
                            fn_body, {ref}, taint_ln_h, line_h, source,
                            signed_vars,
                        ) if taint_ln_h < line_h else _NO_GUARD
                        role_h = 'narrowed_value' if is_narrowing_h else 'sign_conversion'
                        reason_h = (
                            f"{src_width_h}-bit value (via {ref!r}, from "
                            f"{src_fn_h}()) silently truncated to "
                            f"{dest_width_h}-bit {lhs_var!r}; a later bounds "
                            f"check on {lhs_var!r} may pass even when the "
                            f"original value would not"
                        ) if is_narrowing_h else (
                            f"{src_width_h}-bit unsigned value (via {ref!r}, from "
                            f"{src_fn_h}()) stored in signed {lhs_var!r}; values "
                            f"with the MSB set become negative, bypassing unsigned "
                            f"ceiling checks"
                        )
                        findings.append({
                            'function':        fn_name,
                            'file':            str(filepath),
                            'category':        'H',
                            'severity':        'medium',
                            'taint_source_fn': src_fn_h,
                            'tainted_var':     lhs_var,
                            'taint_line':      line_h,
                            'taint_snippet':   snippet_h,
                            'sink_fn':         'narrowing_assignment',
                            'sink_line':       line_h,
                            'sink_snippet':    snippet_h,
                            'sink_arg_index':  0,
                            'sink_arg_role':   role_h,
                            'src_width':       src_width_h,
                            'dest_width':      dest_width_h,
                            'dest_type':       f'u{dest_width_h}',
                            'possibly_guarded': guarded_h.found,
                            'guard_kind':       guarded_h.kind,
                            'reason':          reason_h,
                        })

                # ── Category K: tainted step in loop advancement ──
                # `offset += tainted_len` inside a loop — if tainted_len is
                # zero the loop never terminates (soft lockup / DoS).
                # Only fires for `+=` (not `-=`, `*=`), only inside loops.
                if is_merge and assign_op == '+=' and lhs_var is not None:
                    if _enclosing_loop(node, fn_body) is not None:
                        k_line    = node.start_point[0] + 1
                        taint_ln_k = tainted[ref]['line']
                        guard_k = _find_guards_between(
                            fn_body, {ref}, taint_ln_k, k_line, source,
                        ) if taint_ln_k < k_line else _NO_GUARD
                        src_fn_k = tainted[ref]['source_fn']
                        findings.append({
                            'function':        fn_name,
                            'file':            str(filepath),
                            'category':        'K',
                            'severity':        'medium',
                            'taint_source_fn': src_fn_k,
                            'tainted_var':     ref,
                            'taint_line':      taint_ln_k,
                            'taint_snippet':   get_source_line(source, taint_ln_k),
                            'sink_fn':         'loop_advance',
                            'sink_line':       k_line,
                            'sink_lines':      [k_line],
                            'sink_snippet':    get_source_line(source, k_line),
                            'sink_arg_index':  0,
                            'sink_arg_role':   'loop_step',
                            'possibly_guarded': guard_k.found,
                            'guard_kind':       guard_k.kind,
                            'propagation':     'intra',
                            'reason':          (
                                f"server-supplied value {ref!r} (from "
                                f"{src_fn_k}()) used as loop step in "
                                f"`{lhs_var} += {ref}` — if the server sends "
                                f"zero the loop never advances (soft lockup)"
                            ),
                        })

                # ── Category R: remaining-length underflow in loop ──
                # `remaining -= tainted_len` inside a loop — if tainted_len >
                # remaining the unsigned subtraction wraps to a huge value,
                # causing an infinite loop or corrupted remaining accounting.
                # Only fires for `-=` inside loops; a plain `=` form is a
                # known gap. Outside loops, prop_underflow (Stage 1.7) covers it.
                # Skipped for signed minuend types: a post-subtraction `< 0`
                # check is a valid guard for signed types not modelled here.
                # Skipped when RHS is min/min_t with the minuend as an argument:
                #   `remaining -= min(remaining, len)` ≤ remaining, never underflows.
                _r_rhs_min = (
                    rhs is not None
                    and rhs.type == 'call_expression'
                    and (fn_r := rhs.child_by_field_name('function')) is not None
                    and node_text(fn_r, source) in _CEILING_MACROS
                    and any(lhs_var in _names_in(a, source) for a in _arg_nodes(rhs))
                )
                if (is_merge and assign_op == '-=' and lhs_var is not None
                        and lhs_var not in signed_vars
                        and not _r_rhs_min):
                    if _enclosing_loop(node, fn_body) is not None:
                        r_line     = node.start_point[0] + 1
                        taint_ln_r = tainted[ref]['line']
                        guard_r = _find_underflow_guard(
                            fn_body, lhs_var, ref, taint_ln_r, r_line, source,
                        ) if taint_ln_r < r_line else _NO_GUARD
                        src_fn_r = tainted[ref]['source_fn']
                        findings.append({
                            'function':        fn_name,
                            'file':            str(filepath),
                            'category':        'R',
                            'severity':        'medium',
                            'taint_source_fn': src_fn_r,
                            'tainted_var':     ref,
                            'taint_line':      taint_ln_r,
                            'taint_snippet':   get_source_line(source, taint_ln_r),
                            'sink_fn':         'remaining_underflow',
                            'sink_line':       r_line,
                            'sink_lines':      [r_line],
                            'sink_snippet':    get_source_line(source, r_line),
                            'sink_arg_index':  0,
                            'sink_arg_role':   'remaining_decrement',
                            'minuend_var':     lhs_var,
                            'possibly_guarded': guard_r.found,
                            'guard_kind':       guard_r.kind,
                            'propagation':     'intra',
                            'reason':          (
                                f"server-supplied value {ref!r} (from "
                                f"{src_fn_r}()) subtracted from {lhs_var!r} "
                                f"inside a loop without a prior check that "
                                f"{ref!r} <= {lhs_var!r} — unsigned underflow "
                                f"wraps to a huge value"
                            ),
                        })

                # ── Category R (non-compound form): remaining = remaining - tainted ──
                # `remaining = remaining - tainted_len` is semantically identical
                # to `remaining -= tainted_len` but uses a plain `=` with a binary
                # subtraction RHS.  Shares the same guards, staleness, and min-cap
                # checks via _find_underflow_guard.
                # Skipped when the right operand of `-` is itself min-capped to
                # the minuend: `remaining = remaining - min(remaining, len)`.
                if (not is_merge and assign_op == '='
                        and lhs_var is not None
                        and lhs_var not in signed_vars
                        and _rhs_is_self_minus(rhs, lhs_var, source)):
                    # `rhs.children[2]` is the right operand (subtrahend) of the `-`.
                    nc_right = rhs.children[2] if rhs is not None and len(rhs.children) >= 3 else None
                    _nc_rhs_min = (
                        nc_right is not None
                        and nc_right.type == 'call_expression'
                        and (nc_fn := nc_right.child_by_field_name('function')) is not None
                        and node_text(nc_fn, source) in _CEILING_MACROS
                        and any(lhs_var in _names_in(a, source) for a in _arg_nodes(nc_right))
                    )
                    if not _nc_rhs_min and _enclosing_loop(node, fn_body) is not None:
                        r_line     = node.start_point[0] + 1
                        taint_ln_r = tainted[ref]['line']
                        guard_r = _find_underflow_guard(
                            fn_body, lhs_var, ref, taint_ln_r, r_line, source,
                        ) if taint_ln_r < r_line else _NO_GUARD
                        src_fn_r = tainted[ref]['source_fn']
                        findings.append({
                            'function':        fn_name,
                            'file':            str(filepath),
                            'category':        'R',
                            'severity':        'medium',
                            'taint_source_fn': src_fn_r,
                            'tainted_var':     ref,
                            'taint_line':      taint_ln_r,
                            'taint_snippet':   get_source_line(source, taint_ln_r),
                            'sink_fn':         'remaining_underflow',
                            'sink_line':       r_line,
                            'sink_lines':      [r_line],
                            'sink_snippet':    get_source_line(source, r_line),
                            'sink_arg_index':  0,
                            'sink_arg_role':   'remaining_decrement',
                            'minuend_var':     lhs_var,
                            'possibly_guarded': guard_r.found,
                            'guard_kind':       guard_r.kind,
                            'propagation':     'intra',
                            'reason':          (
                                f"server-supplied value {ref!r} (from "
                                f"{src_fn_r}()) subtracted from {lhs_var!r} "
                                f"inside a loop without a prior check that "
                                f"{ref!r} <= {lhs_var!r} — unsigned underflow "
                                f"wraps to a huge value"
                            ),
                        })

        # ── Sink / call site ──
        elif node.type == 'call_expression':
            fn_id = next((c for c in node.children if c.type == 'identifier'), None)
            if not fn_id:
                continue
            callee = node_text(fn_id, source)
            args = _arg_nodes(node)
            call_line = node.start_point[0] + 1

            # ── Output-parameter taint sources ──
            # Calls like ceph_decode_32_safe(p, end, v, bad) or
            # xdr_stream_decode_u32(xdr, &count) deliver tainted data via an
            # argument, not via their return value.  Extract the output variable
            # name and add it to the taint set.
            out_spec = _OUTPUT_TAINT_CALLS.get(callee)
            if out_spec is not None:
                out_idx, out_width = out_spec
                if out_idx < len(args):
                    out_arg = args[out_idx]
                    # Strip address-of (&var → var) for pointer-output style.
                    if (out_arg.type == 'pointer_expression'
                            and out_arg.children
                            and out_arg.children[0].type == '&'):
                        out_arg = next((c for c in out_arg.children
                                        if c.type == 'identifier'), None)
                    if out_arg is not None and out_arg.type == 'identifier':
                        out_var = node_text(out_arg, source)
                        tainted[out_var] = {
                            'source_fn': callee,
                            'line':      call_line,
                            'kind':      'value',
                            'width':     out_width,
                        }
                        killed.pop(out_var, None)

            # Emit call event for any call with tainted arguments; used by
            # cross-function Phase 2 to match against param_sink_map.
            t_args = _collect_tainted_args(args, source, tainted, call_line)
            if t_args:
                call_events.append({
                    'callee': callee,
                    'line': call_line,
                    'call_snippet': get_source_line(source, call_line),
                    'tainted_args': t_args,
                })

            # ── Category D: strlen / strlcpy on server-supplied buffer ──
            #
            # Must run BEFORE the `if not sink_info` guard so functions that
            # are not in DANGEROUS_SINKS (strlen, strcat, strdup, kstrdup) are
            # still checked.  strlcpy IS in DANGEROUS_SINKS (size arg), but
            # we additionally flag its source arg here.
            d_arg_idx = _STRING_UNSAFE_SINKS.get(callee)
            if d_arg_idx is not None and d_arg_idx < len(args):
                d_arg = args[d_arg_idx]
                d_ref = _node_references_tainted_var(d_arg, source, tainted)
                if d_ref and tainted[d_ref]['kind'] == 'pointer':
                    d_info = tainted[d_ref]
                    d_taint_line = d_info['line']
                    if d_taint_line < call_line:
                        d_guarded = _find_string_guard(
                            fn_body, d_ref, d_taint_line, call_line, source,
                        )
                        findings.append({
                            'function':        fn_name,
                            'file':            str(filepath),
                            'category':        'D',
                            'severity':        'high',
                            'taint_source_fn': d_info['source_fn'],
                            'tainted_var':     d_ref,
                            'taint_line':      d_taint_line,
                            'taint_snippet':   get_source_line(source, d_taint_line),
                            'sink_fn':         callee,
                            'sink_line':       call_line,
                            'sink_snippet':    get_source_line(source, call_line),
                            'sink_arg_index':  d_arg_idx,
                            'sink_arg_role':   'string_arg',
                            'possibly_guarded': d_guarded,
                            'reason': (
                                f"pointer {d_ref!r} derived from "
                                f"{d_info['source_fn']}() offset arithmetic "
                                f"passed to {callee}() (arg {d_arg_idx}) without "
                                f"a prior strnlen() or memchr() to verify null "
                                f"termination within packet bounds"
                            ),
                        })

            # ── Category M: tainted pointer reaching `%s` in format string ──
            #
            # Fires when a server-supplied, potentially non-NUL-terminated
            # pointer argument matches a bare `%s` (no .precision limit) in a
            # format-sink call (printk, cifs_dbg, seq_printf, etc.).  Only
            # 'pointer' taint kind is relevant — a tainted integer reaching %d
            # is not an OOB read.
            m_fmt_idx = _FORMAT_SINK_FNS.get(callee)
            if m_fmt_idx is not None and m_fmt_idx < len(args):
                fmt_str = _extract_format_string(args[m_fmt_idx], source)
                if fmt_str:
                    for m_rel_idx in _percent_s_arg_indices(fmt_str):
                        m_abs_idx = m_fmt_idx + 1 + m_rel_idx
                        if m_abs_idx >= len(args):
                            continue
                        m_arg = args[m_abs_idx]
                        m_ref = _node_references_tainted_var(m_arg, source, tainted)
                        if not m_ref:
                            continue
                        m_info = tainted[m_ref]
                        if m_info['kind'] != 'pointer':
                            continue
                        m_taint_line = m_info['line']
                        if m_taint_line >= call_line:
                            continue
                        m_guarded = _find_string_guard(
                            fn_body, m_ref, m_taint_line, call_line, source,
                        )
                        findings.append({
                            'function':        fn_name,
                            'file':            str(filepath),
                            'category':        'M',
                            'severity':        'medium',
                            'taint_source_fn': m_info['source_fn'],
                            'tainted_var':     m_ref,
                            'taint_line':      m_taint_line,
                            'taint_snippet':   get_source_line(source, m_taint_line),
                            'sink_fn':         callee,
                            'sink_line':       call_line,
                            'sink_lines':      [call_line],
                            'sink_snippet':    get_source_line(source, call_line),
                            'sink_arg_index':  m_abs_idx,
                            'sink_arg_role':   'format_string_s',
                            'propagation':     'intra',
                            'possibly_guarded': m_guarded,
                            'reason':          (
                                f"pointer {m_ref!r} (from {m_info['source_fn']}()) "
                                f"passed as `%s` argument to {callee}() without "
                                f"a prior strnlen()/memchr() to verify NUL "
                                f"termination — OOB slab read until first NUL "
                                f"past the packet boundary"
                            ),
                        })

            sink_info = DANGEROUS_SINKS.get(callee)
            if not sink_info:
                continue

            sink_fn = callee
            sink_line = call_line
            sink_snippet = get_source_line(source, sink_line)

            # Check size arguments (Category B)
            for idx in sink_info.get('size_args', []):
                if idx >= len(args):
                    continue
                arg = args[idx]
                role = ('count' if sink_info.get('is_counted') and
                        idx == sink_info['size_args'][0] else 'size')

                src_fn = _node_has_taint_source_call(arg, source)
                tainted_var = None
                taint_line = sink_line
                taint_indirect = False

                if src_fn:
                    tainted_var = node_text(arg, source)[:40]
                    taint_line = sink_line
                else:
                    ref = _node_references_tainted_var(arg, source, tainted)
                    if ref:
                        src_fn = tainted[ref]['source_fn']
                        tainted_var = ref
                        taint_line = tainted[ref]['line']
                        taint_indirect = True

                if src_fn:
                    guarded = _find_guards_between(
                        fn_body, {tainted_var} if tainted_var else set(),
                        taint_line, sink_line, source,
                        signed_vars, sink_expr=arg,
                    )
                    findings.append({
                        'function': fn_name,
                        'file': str(filepath),
                        'category': 'B',
                        'severity': 'high',
                        'taint_source_fn': src_fn,
                        'tainted_var': tainted_var or '(inline)',
                        'taint_line': taint_line,
                        'taint_snippet': get_source_line(source, taint_line),
                        'taint_indirect': taint_indirect,
                        'sink_fn': sink_fn,
                        'sink_line': sink_line,
                        'sink_snippet': sink_snippet,
                        'sink_arg_index': idx,
                        'sink_arg_role': role,
                        'possibly_guarded': guarded.found,
                        'guard_kind':       guarded.kind,
                        'reason': (
                            f"server-supplied value from {src_fn}() used as {role} "
                            f"argument {idx} to {sink_fn}() without bounds check"
                        ),
                    })

            # Integer overflow check: tainted value in multiplicative/additive
            # size expression (e.g., kmalloc(count * sizeof(foo))).
            # Emits a separate 'size_mul_overflow' finding; the dedup pass at
            # the end of _scan_body suppresses the redundant plain Cat B for
            # the same (sink_fn, sink_line, arg_idx).
            for idx in sink_info.get('size_args', []):
                if idx >= len(args):
                    continue
                for hit in _find_overflow_in_size_arg(args[idx], source, tainted):
                    # No sink_expr: the arithmetic here is the finding, so
                    # covers-base-not-offset would fire on every one and say
                    # nothing the overflow flag does not already say.
                    guarded = _find_guards_between(
                        fn_body, {hit['tainted_var']},
                        hit['taint_line'], sink_line, source,
                        signed_vars,
                    )
                    op_word = 'multiplication' if hit['op'] == '*' else 'addition'
                    findings.append({
                        'function':        fn_name,
                        'file':            str(filepath),
                        'category':        'B',
                        'severity':        'high',
                        'overflow':        True,
                        'overflow_op':     hit['op'],
                        'overflow_lhs':    hit['lhs_text'],
                        'overflow_rhs':    hit['rhs_text'],
                        'taint_source_fn': hit['taint_source'],
                        'tainted_var':     hit['tainted_var'],
                        'taint_line':      hit['taint_line'],
                        'taint_snippet':   get_source_line(source, hit['taint_line']),
                        'sink_fn':         sink_fn,
                        'sink_line':       sink_line,
                        'sink_snippet':    sink_snippet,
                        'sink_arg_index':  idx,
                        'sink_arg_role':   'size_mul_overflow',
                        'possibly_guarded': guarded.found,
                        'guard_kind':       guarded.kind,
                        'reason': (
                            f"integer overflow risk: {hit['lhs_text']} {hit['op']} "
                            f"{hit['rhs_text']} passed as size to {sink_fn}(); "
                            f"tainted {hit['tainted_var']} (from {hit['taint_source']}()) "
                            f"could cause {op_word} to wrap, producing an undersized "
                            f"allocation — use kmalloc_array() or check_mul_overflow()"
                        ),
                    })

            # Check pointer arguments (Category A)
            for idx in sink_info.get('ptr_args', []):
                if idx >= len(args):
                    continue
                arg = args[idx]
                ref = _node_references_tainted_var(arg, source, tainted)
                if not ref:
                    continue
                info = tainted[ref]
                if info['kind'] != 'pointer':
                    continue  # Only flag pointer-tainted values as ptr args
                taint_line = info['line']
                guarded = _find_guards_between(
                    fn_body, {ref}, taint_line, sink_line, source,
                    signed_vars, sink_expr=arg,
                )
                findings.append({
                    'function': fn_name,
                    'file': str(filepath),
                    'category': 'A',
                    'severity': 'high',
                    'taint_source_fn': info['source_fn'],
                    'tainted_var': ref,
                    'taint_line': taint_line,
                    'taint_snippet': get_source_line(source, taint_line),
                    'sink_fn': sink_fn,
                    'sink_line': sink_line,
                    'sink_snippet': sink_snippet,
                    'sink_arg_index': idx,
                    'sink_arg_role': 'pointer',
                    'possibly_guarded': guarded.found,
                    'guard_kind':       guarded.kind,
                    'reason': (
                        f"pointer derived from server-supplied {info['source_fn']}() "
                        f"used as pointer argument {idx} to {sink_fn}() "
                        f"without bounds check"
                    ),
                })

        # ── Category F: loop with server-supplied iteration bound ──
        elif node.type in ('for_statement', 'while_statement', 'do_statement'):
            cond = node.child_by_field_name('condition')
            if cond is None:
                continue

            loop_line = node.start_point[0] + 1
            src_fn = ref = None
            taint_line = loop_line

            # Walk condition for a relational comparison (< <= > >=) that
            # involves a tainted variable.  Equality checks (== !=) are state
            # tests, not iteration bounds — skip them.
            for n in _walk(cond):
                if n.type != 'binary_expression':
                    continue
                if not any(c.type in ('<', '<=', '>', '>=') for c in n.children):
                    continue
                ref = _node_references_tainted_var(n, source, tainted)
                if ref:
                    src_fn = tainted[ref]['source_fn']
                    taint_line = tainted[ref]['line']
                    break
                src_fn = _node_has_taint_source_call(n, source)
                if src_fn:
                    break

            if src_fn is None:
                continue

            tainted_var_name = ref or '(inline)'
            loop_type = {
                'for_statement':   'for_loop',
                'while_statement': 'while_loop',
                'do_statement':    'do_loop',
            }[node.type]

            sink_line = loop_line
            sink_snippet = get_source_line(source, sink_line)
            guarded = _find_guards_between(
                fn_body, {ref} if ref else set(),
                taint_line, sink_line, source,
                signed_vars, sink_expr=node.child_by_field_name('condition'),
            )
            findings.append({
                'function':        fn_name,
                'file':            str(filepath),
                'category':        'F',
                'severity':        'medium',
                'taint_source_fn': src_fn,
                'tainted_var':     tainted_var_name,
                'taint_line':      taint_line,
                'taint_snippet':   get_source_line(source, taint_line),
                'sink_fn':         loop_type,
                'sink_line':       sink_line,
                'sink_snippet':    sink_snippet,
                'sink_arg_index':  0,
                'sink_arg_role':   'loop_bound',
                'possibly_guarded': guarded.found,
                'guard_kind':       guarded.kind,
                'reason': (
                    f"server-supplied value {tainted_var_name!r} "
                    f"(from {src_fn}()) controls loop iteration count "
                    f"without validation against buffer size"
                ),
            })

        # ── Category E: dereference of pointer derived from server offset ──
        #
        # Pattern: offset = le32_to_cpu(hdr->Off); ptr = base + offset; ptr->field
        # The ptr variable is tracked as kind='pointer'.  Accessing struct fields
        # through it without first verifying offset + sizeof(*ptr) <= pkt_end is
        # an OOB read.
        #
        # Only flags named pointer variables (kind='pointer' in tainted), not
        # inline cast expressions — those are a known gap for a future follow-up.
        elif node.type == 'field_expression':
            if not any(c.type == '->' for c in node.children):
                continue   # .field on a value type — safe

            arg = node.child_by_field_name('argument')
            if arg is None:
                continue

            ref = _node_references_tainted_var(arg, source, tainted)
            if not ref or tainted[ref]['kind'] != 'pointer':
                continue

            info = tainted[ref]
            taint_line = info['line']
            sink_line = node.start_point[0] + 1
            if taint_line >= sink_line:
                continue

            stmt_key = (ref, _enclosing_stmt(node, fn_body))
            if stmt_key in deref_seen:
                first = deref_seen[stmt_key]
                first['deref_sites'] += 1
                continue

            fld_node = node.child_by_field_name('field')
            field_name = node_text(fld_node, source) if fld_node else '?'
            sink_snippet = get_source_line(source, sink_line)
            guarded = _find_guards_between(
                fn_body, {ref}, taint_line, sink_line, source,
                signed_vars, sink_expr=arg,
            )
            findings.append({
                'function':        fn_name,
                'file':            str(filepath),
                'category':        'E',
                'severity':        'high',
                'taint_source_fn': info['source_fn'],
                'tainted_var':     ref,
                'taint_line':      taint_line,
                'taint_snippet':   get_source_line(source, taint_line),
                'sink_fn':         'ptr_deref',
                'sink_line':       sink_line,
                'sink_snippet':    sink_snippet,
                'sink_arg_index':  0,
                'sink_arg_role':   'tainted_ptr_deref',
                'field_name':      field_name,
                'deref_sites':     1,
                'possibly_guarded': guarded.found,
                'guard_kind':       guarded.kind,
                'reason': (
                    f"pointer {ref!r} derived from {info['source_fn']}() offset "
                    f"arithmetic used without verifying offset + sizeof(*{ref}) "
                    f"<= packet_end; {ref}->{field_name} may read beyond packet bounds"
                ),
            })
            deref_seen[stmt_key] = findings[-1]

        # ── Category C: array subscript with tainted index ──
        elif node.type == _SUBSCRIPT_NODE:
            # subscript_expression: [array, '[', index, ']']
            idx_node = next(
                (c for c in node.children if c.type not in ('[', ']') and
                 c != node.children[0]),
                None,
            )
            if idx_node is None:
                continue

            src_fn = _node_has_taint_source_call(idx_node, source)
            ref = None
            taint_line = node.start_point[0] + 1

            if src_fn:
                pass  # direct taint source inline in subscript
            else:
                ref = _node_references_tainted_var(idx_node, source, tainted)
                if ref:
                    src_fn = tainted[ref]['source_fn']
                    taint_line = tainted[ref]['line']

            if not src_fn:
                continue

            sink_line = node.start_point[0] + 1
            sink_snippet = get_source_line(source, sink_line)
            guarded = _find_guards_between(
                fn_body, {ref} if ref else set(),
                taint_line, sink_line, source,
                signed_vars, sink_expr=idx_node,
            )
            findings.append({
                'function': fn_name,
                'file': str(filepath),
                'category': 'C',
                'severity': 'high',
                'taint_source_fn': src_fn,
                'tainted_var': ref or node_text(idx_node, source)[:40],
                'taint_line': taint_line,
                'taint_snippet': get_source_line(source, taint_line),
                'sink_fn': '[]',
                'sink_line': sink_line,
                'sink_snippet': sink_snippet,
                'sink_arg_index': 0,
                'sink_arg_role': 'subscript',
                'possibly_guarded': guarded.found,
                'guard_kind':       guarded.kind,
                'reason': (
                    f"server-supplied value from {src_fn}() used as array subscript "
                    f"without bounds check"
                ),
            })

        # ── Category L: tainted shift amount ──
        # Shifting by >= the bit-width of the type is UB in C; on x86 the
        # hardware masks the count modulo 64 so the result appears but is
        # wrong, while on ARM a count >= 32 yields 0 for logical shifts.
        # Drivers and protocol parsers that extract a page_order, exponent,
        # or field width directly from a packet and then compute `1 << order`
        # are vulnerable to this.
        elif (node.type == 'binary_expression'
              and len(node.children) >= 3
              and node_text(node.children[1], source) in ('<<', '>>')):
            shift_amount_node = node.children[2]
            src_fn = _node_has_taint_source_call(shift_amount_node, source)
            ref = None
            taint_line = node.start_point[0] + 1

            if src_fn:
                pass  # direct taint source inline as the shift amount
            else:
                ref = _node_references_tainted_var(
                    shift_amount_node, source, tainted)
                if ref:
                    src_fn = tainted[ref]['source_fn']
                    taint_line = tainted[ref]['line']

            if not src_fn:
                continue

            sink_line = node.start_point[0] + 1
            sink_snippet = get_source_line(source, sink_line)
            op = node_text(node.children[1], source)
            guarded = _find_guards_between(
                fn_body, {ref} if ref else set(),
                taint_line, sink_line, source,
                signed_vars, sink_expr=shift_amount_node,
            )
            findings.append({
                'function': fn_name,
                'file': str(filepath),
                'category': 'L',
                'severity': 'medium',
                'taint_source_fn': src_fn,
                'tainted_var': ref or node_text(shift_amount_node, source)[:40],
                'taint_line': taint_line,
                'taint_snippet': get_source_line(source, taint_line),
                'sink_fn': op,
                'sink_line': sink_line,
                'sink_snippet': sink_snippet,
                'sink_arg_index': 1,
                'sink_arg_role': 'shift_amount',
                'possibly_guarded': guarded.found,
                'guard_kind':       guarded.kind,
                'reason': (
                    f"server-supplied value from {src_fn}() used as {op} shift "
                    f"amount without bounding it below the type width — shifting "
                    f"by >= width is undefined behaviour in C"
                ),
            })

    # Deduplicate and resolve conflicts between overflow and plain Cat B.
    # When an overflow finding and a plain Cat B cover the same
    # (function, sink_fn, sink_line, arg_idx), suppress the plain Cat B —
    # the overflow finding is more specific and has the right fix suggestion.
    overflow_locs = {
        (f['function'], f['sink_fn'], f['sink_line'], f['sink_arg_index'])
        for f in findings if f.get('overflow')
    }

    seen = set()
    unique = []
    for f in findings:
        loc = (f['function'], f['sink_fn'], f['sink_line'], f['sink_arg_index'])
        if (f['category'] == 'B' and not f.get('overflow') and
                f['sink_arg_role'] in ('size', 'count') and loc in overflow_locs):
            continue   # superseded by the more specific overflow finding
        key = (f['category'], f.get('sink_arg_role', ''), f['tainted_var'],
               f['sink_fn'], f['sink_line'])
        if key not in seen:
            seen.add(key)
            unique.append(f)

    # One value reaching many sinks that ask the same question of it is one
    # thing to check, not many: `smb_cmd` in __release_mid() indexes twelve
    # per-command stats arrays and `nlen` in check_wsl_eas() is the length
    # argument to eight strncmp()s.  Whoever answers "is it bounded here?"
    # answers it for all of them at once.  The guard verdict is part of the key
    # so a use the guard reaches and one it does not stay separate, and so does
    # the role, so a size argument never merges with a subscript.
    repeats = {}
    collapsed = []
    for f in unique:
        key = (f['tainted_var'], f['taint_line'], f['category'],
               f['sink_fn'], f.get('sink_arg_role', ''),
               f['possibly_guarded'], f.get('guard_kind', ''))
        first = repeats.get(key)
        if first is None:
            f['sink_lines'] = [f['sink_line']]
            repeats[key] = f
            collapsed.append(f)
        else:
            first['sink_lines'].append(f['sink_line'])

    return collapsed, call_events


# ---------------------------------------------------------------------------
# Category I: struct field read before sizeof header size check
# ---------------------------------------------------------------------------

# Statement types whose condition field is checked before the body executes.
# do_statement is excluded: its condition runs AFTER the first body iteration,
# so it does not guard reads that happen at the top of the body.
# Substrings that mark a variable name as a "size/length" value.
# Used to identify the length-variable side of a named-constant guard comparison.
_SIZE_VAR_WORDS = frozenset({'len', 'length', 'size', 'sz', 'count', 'cnt'})

# Comparison operators that establish a bound.
_CMP_OPS = frozenset({'<', '<=', '>', '>='})


def _condition_has_named_size_guard(cond, source):
    """
    True if `cond` contains a relational comparison between a size/length-
    looking variable and a named constant identifier (not sizeof, not a
    numeric literal).

    This covers patterns like `if (skb->len < HCI_CC_READ_BD_ADDR_SIZE)` or
    `if (recv_len < MY_STRUCT_MIN_SIZE)` where the constant is defined in a
    header the parser never sees.  The check is conservative — it credits any
    such comparison regardless of the constant's actual numeric value; Stage 2
    verifies sufficiency.

    "Size/length-looking" is determined by the last identifier component of the
    variable text: `skb->len` → `len` (hit), `remaining_bytes` → no (miss).
    """
    for n in _walk(cond):
        if n.type != 'binary_expression':
            continue
        op_node = n.child_by_field_name('operator')
        if op_node is None or node_text(op_node, source) not in _CMP_OPS:
            continue
        left = n.child_by_field_name('left')
        right = n.child_by_field_name('right')
        if left is None or right is None:
            continue
        for size_side, const_side in ((left, right), (right, left)):
            if size_side.type not in ('identifier', 'field_expression',
                                      'pointer_expression'):
                continue
            # Last component of the variable name must look like a size/length.
            size_text = node_text(size_side, source)
            last_part = re.split(r'[->.]+', size_text)[-1].strip().lower()
            if not any(word in last_part for word in _SIZE_VAR_WORDS):
                continue
            # Constant side must be a bare identifier (not a numeric literal,
            # not sizeof — those are handled by Path 1 above).
            if const_side.type == 'identifier':
                return True
    return False


_GUARD_STMT_TYPES = frozenset({'if_statement', 'while_statement', 'for_statement'})

# Macro/function calls used as standalone expression statements (not inside an
# if/while/for condition) that implement a sizeof-based length guard.
#
# Example — Ceph messenger:
#   ceph_decode_need(&p, end, sizeof(*hdr2), bad);
# expands to `if (!ceph_has_room(p, end, n)) goto bad;`.  At source level
# this is a call_expression statement, invisible to the branch-condition
# walker above.  Callee names listed here are checked for sizeof arguments
# as an additional guard-detection pass.
_SIZEOF_GUARD_CALLS = frozenset({
    'ceph_decode_need',   # Ceph: ceph_decode_need(&p, end, sizeof(*hdr), bad)
})


def _eval_named_size_guard(cond, source, defines_table, struct_type):
    """
    Given a condition node that passed _condition_has_named_size_guard, try to
    resolve the named constant and verify it is >= the minimum size of
    struct_type.

    Returns:
        True  — constant resolved and is large enough
        False — constant resolved but is too small (guard is insufficient)
        None  — constant could not be resolved (fall back to conservative credit)
    """
    from bounds_checker.parsers.constant_resolver import eval_constant

    struct_min = _WIRE_STRUCT_MIN_BYTES.get(struct_type, 0)
    # Walk the condition for binary_expression nodes with size-variable comparisons.
    for n in _walk(cond):
        if n.type != 'binary_expression':
            continue
        op_node = n.child_by_field_name('operator')
        if op_node is None or node_text(op_node, source) not in _CMP_OPS:
            continue
        left  = n.child_by_field_name('left')
        right = n.child_by_field_name('right')
        if left is None or right is None:
            continue
        for size_side, const_side in ((left, right), (right, left)):
            size_text = node_text(size_side, source)
            last_part = re.split(r'[->.]+', size_text)[-1].strip().lower()
            if not any(word in last_part for word in _SIZE_VAR_WORDS):
                continue
            if const_side.type != 'identifier':
                continue
            const_name = node_text(const_side, source)
            val = eval_constant(const_name, defines_table,
                                wire_struct_min_bytes=_WIRE_STRUCT_MIN_BYTES)
            if val is None:
                return None   # Can't resolve — be conservative
            return val >= struct_min
    return None   # Pattern matched but no resolvable constant found


def _has_sizeof_guard(fn_body, ptr_var, struct_type, before_line, source,
                      alias_roots=None, var_type_map=None, defines_table=None):
    """
    True if there is an if/while/for statement before before_line whose
    condition contains sizeof(struct_type) or sizeof(*ptr_var).

    Accepts both `sizeof(struct T)` (type_descriptor child) and `sizeof(*ptr)`
    (text match for '*ptr_var' inside the sizeof expression).

    while and for conditions guard their loop bodies (condition executes before
    each iteration, so a sizeof check in the condition protects field reads
    inside the body).  do-while is excluded because its condition runs after
    the first iteration.

    `defines_table` — optional {name: value_text} mapping from the caller's
    source file and its headers, used to verify that a named-constant guard
    (Path 1b) is actually large enough for `struct_type`.  If None, Path 1b
    falls back to conservative credit (always True).

    When alias_roots and var_type_map are supplied (Steps 4–5), also checks
    sizeof(*alias_var) for alias variables sharing the same root buffer as
    ptr_var when the alias struct type is at least as large as struct_type.
    """
    # Collect variable names whose sizeof expression counts as a guard.
    # ptr_var=None means "struct_type name match only, no text match" — used
    # when calling from the caller-enumeration path where the arg variable
    # name is unknown or not a simple identifier.
    guard_vars = {ptr_var} if ptr_var else set()
    if alias_roots and var_type_map and ptr_var:
        my_roots = alias_roots.get(ptr_var, frozenset())
        if my_roots:
            ptr_min_sz = _WIRE_STRUCT_MIN_BYTES.get(struct_type, 0)
            for alias_var, alias_root_set in alias_roots.items():
                if alias_var == ptr_var or not (my_roots & alias_root_set):
                    continue
                alias_type = var_type_map.get(alias_var)
                if alias_type is None:
                    continue
                alias_min_sz = _WIRE_STRUCT_MIN_BYTES.get(alias_type, 0)
                # Credit when alias struct >= ptr struct in size, or same type.
                if alias_type == struct_type or (
                        ptr_min_sz > 0 and alias_min_sz >= ptr_min_sz):
                    guard_vars.add(alias_var)

    def _sizeof_matches(sizeof_node):
        """True if sizeof_node matches struct_type by name or any guard_var by text."""
        td = next((c for c in sizeof_node.children if c.type == 'type_descriptor'), None)
        if td is not None:
            td_text = node_text(td, source).strip()
            if (td_text == struct_type
                    or td_text == f'struct {struct_type}'
                    or td_text.replace('struct ', '') == struct_type):
                return True
        sz_text = node_text(sizeof_node, source)
        return any(f'*{gvar}' in sz_text or f'* {gvar}' in sz_text
                   for gvar in guard_vars)

    for node in _walk(fn_body):
        if node.start_point[0] + 1 >= before_line:
            continue

        # Path 1: if/while/for condition containing a sizeof expression.
        if node.type in _GUARD_STMT_TYPES:
            cond = node.child_by_field_name('condition')
            if cond is not None:
                for n in _walk(cond):
                    if n.type == 'sizeof_expression' and _sizeof_matches(n):
                        return True
                # Path 1b: named-constant guard — `if (recv_len < MY_STRUCT_SIZE)`.
                # Named size constants (defined in headers, invisible to the
                # tree-sitter parse of this file) are credited conservatively.
                # Stage 2 verifies whether the constant is actually large enough.
                nc_guard = _condition_has_named_size_guard(cond, source)
                if nc_guard:
                    if defines_table is None:
                        # No resolution available — credit conservatively.
                        return True
                    # Try to resolve the constant and verify sufficiency.
                    resolved = _eval_named_size_guard(
                        cond, source, defines_table, struct_type)
                    if resolved is None:
                        # Constant not resolvable — credit conservatively.
                        return True
                    if resolved:
                        # Resolved and sufficient.
                        return True
                    # Resolved but insufficient — do NOT credit; continue
                    # scanning for a better guard.

        # Path 2: standalone guard macro call with sizeof in its arguments
        # (e.g. ceph_decode_need(&p, end, sizeof(*hdr), bad)).
        elif node.type == 'call_expression':
            if _g_get_callee(node, source) in _SIZEOF_GUARD_CALLS:
                for arg in _arg_nodes(node):
                    for n in _walk(arg):
                        if n.type == 'sizeof_expression' and _sizeof_matches(n):
                            return True

    return False


def scan_cat_i(fn_name, fn_body, source, filepath, var_type_map, defines_table=None):
    """
    Category I: field read from a server-response struct pointer before a
    sizeof(struct T) header size check.

    For each variable declared as a known server-response struct pointer, find
    the first field access (`ptr->field`). If no sizeof guard appears before
    that access, emit a Cat I finding.

    Builds alias_roots (Steps 4–5) to credit sizeof(*alias) guards when:
    - alias and ptr_var share the same root buffer (same underlying memory), and
    - alias struct type is >= ptr_var struct type in size (Step 4: same type;
      Step 5: larger type via _WIRE_STRUCT_MIN_BYTES table).

    Also tracks assignment-expression alias roots (Step 5) so that the
    NULL-init-then-assign pattern is handled.

    Returns a list of finding dicts (one per server-response struct pointer
    that has at least one field access in the function body).
    """
    if not var_type_map:
        return []

    # Build alias root map once per function (Steps 4–5).
    alias_roots = _alias_roots(fn_body, source)

    findings = []

    for ptr_var, struct_type in var_type_map.items():
        if struct_type not in _SERVER_RESPONSE_STRUCTS:
            continue

        # Find the first ->field access on ptr_var
        first_line = None
        first_node = None
        for node in _walk(fn_body):
            if node.type != 'field_expression':
                continue
            obj = node.child_by_field_name('argument')
            if obj is None or obj.type != 'identifier':
                continue
            if node_text(obj, source) != ptr_var:
                continue
            # Only arrow accesses (ptr->field), not dot accesses
            has_arrow = any(
                c.type == '->' for c in node.children
            )
            if not has_arrow:
                continue
            line = node.start_point[0] + 1
            if first_line is None or line < first_line:
                first_line = line
                first_node = node

        if first_node is None:
            continue

        guarded = _has_sizeof_guard(
            fn_body, ptr_var, struct_type, first_line, source,
            alias_roots=alias_roots, var_type_map=var_type_map,
            defines_table=defines_table,
        )

        field_id = first_node.child_by_field_name('field')
        field_name = node_text(field_id, source) if field_id else '?'
        snippet = get_source_line(source, first_line)

        findings.append({
            'function':         fn_name,
            'file':             str(filepath),
            'category':         'I',
            'severity':         'medium',
            'taint_source_fn':  struct_type,
            'tainted_var':      ptr_var,
            'taint_line':       first_line,
            'taint_snippet':    snippet,
            'sink_fn':          f'{ptr_var}->{field_name}',
            'sink_line':        first_line,
            'sink_snippet':     snippet,
            'possibly_guarded': guarded,
            'guard_kind':       'sizeof_check' if guarded else '',
            'reason': (
                f"Field read {ptr_var}->{field_name} from server-response struct "
                f"{struct_type} before sizeof({struct_type}) header size check"
            ),
        })

    return findings


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def scan_function(fn_name, fn_def_node, fn_body, source, filepath):
    """
    Scan one function body for taint flows from TAINT_SOURCES to DANGEROUS_SINKS.

    Returns a list of finding dicts, one per (taint_source, sink) pair:
      {
        'function':        str,
        'file':            str,
        'category':        'A'|'B'|'C',
        'severity':        'high'|'medium',
        'taint_source_fn': str,      # e.g. 'get_unaligned_le16'
        'tainted_var':     str,      # variable name that carries the taint
        'taint_line':      int,
        'taint_snippet':   str,
        'sink_fn':         str,      # e.g. 'memcpy'
        'sink_line':       int,
        'sink_snippet':    str,
        'sink_arg_index':  int,      # which argument is tainted
        'sink_arg_role':   str,      # 'size', 'pointer', 'subscript', 'count'
        'possibly_guarded': bool,
        'guard_kind':      str,      # '' | 'bounded' | 'covers-base-not-offset'
                                     #    | 'upper-bound-only-signed'
        'reason':          str,
      }
    """
    from kernel_analysis.parsers.c_parser import build_var_type_map
    vtm = build_var_type_map(fn_def_node, fn_body, source)
    findings, _ = _scan_body(fn_name, fn_body, source, filepath,
                              var_type_map=vtm)
    findings.extend(scan_cat_i(fn_name, fn_body, source, filepath, vtm))
    return findings


def scan_files(source_paths, verbose=False, cat_i_limit=None, _run_cat_i=True,
               kernel_root=None):
    """
    Scan a list of source files and return all taint findings.

    cat_i_limit: if set, cap the total number of Cat I findings returned
        across all files.  Use when running tree-wide to manage LLM quota.
    _run_cat_i: set to False to skip the Cat I sub-scan entirely (when 'I'
        is not in the requested categories).
    kernel_root: path to the kernel source root used for resolving #include
        paths when evaluating named-constant guards.  If None, constant
        resolution falls back to conservative credit (always True).

    Returns list of finding dicts (see scan_function for schema).
    """
    from kernel_analysis.parsers.c_parser import (
        parse_file, find_functions, build_var_type_map,
    )
    _build_defines = None
    if kernel_root is not None and _run_cat_i:
        try:
            from bounds_checker.parsers.constant_resolver import build_defines_table
            _build_defines = build_defines_table
        except ImportError:
            pass

    all_findings = []
    cat_i_count = 0
    for path in source_paths:
        try:
            tree, source = parse_file(path)
        except Exception as e:
            if verbose:
                print(f"  [skip {path}: {e}]")
            continue

        # Build defines table once per file (cached inside constant_resolver).
        defines_table = None
        if _build_defines is not None:
            try:
                defines_table = _build_defines(str(path), str(kernel_root))
            except Exception:
                pass

        for fn in find_functions(tree, source):
            vtm = build_var_type_map(fn['node'], fn['body'], source)
            findings, _ = _scan_body(
                fn['name'], fn['body'], source, path,
                var_type_map=vtm,
            )
            all_findings.extend(findings)
            if _run_cat_i and (cat_i_limit is None or cat_i_count < cat_i_limit):
                cat_i = scan_cat_i(fn['name'], fn['body'], source, path, vtm,
                                   defines_table=defines_table)
                if cat_i_limit is not None:
                    cat_i = cat_i[:cat_i_limit - cat_i_count]
                cat_i_count += len(cat_i)
                all_findings.extend(cat_i)

    return all_findings


# ---------------------------------------------------------------------------
# Categories G1 / G2: user-copy correctness
# ---------------------------------------------------------------------------

# Functions whose return value must be checked (returns bytes NOT copied; 0 = success).
_COPY_USER_FNS = frozenset({
    'copy_from_user', 'copy_to_user',
    '__copy_from_user', '__copy_to_user',
    'get_user', 'put_user',
    '__get_user', '__put_user',
    'clear_user',
})

# Explicit size-argument index for the copy functions that take one.
# get_user / put_user copy a single typed value — no explicit size arg.
_COPY_USER_SIZE_ARG = {
    'copy_from_user':   2,
    'copy_to_user':     2,
    '__copy_from_user': 2,
    '__copy_to_user':   2,
    'clear_user':       1,
}


def _g_get_callee(call_node, source):
    fn_child = call_node.child_by_field_name('function')
    if fn_child is None:
        return ''
    if fn_child.type == 'identifier':
        return node_text(fn_child, source)
    for n in _walk(fn_child):
        if n.type == 'identifier':
            return node_text(n, source)
    return ''


def _g1_retval_checked(fn_body, var_name, after_line, source):
    """
    Return True if var_name appears in a conditional check or return_statement
    anywhere in fn_body after after_line.  Heuristic: presence of the variable
    in any condition context is treated as a check.
    """
    _COND_TYPES = frozenset({
        'if_statement', 'while_statement', 'do_statement',
        'for_statement', 'conditional_expression',
    })
    for node in _walk(fn_body):
        if node.start_point[0] + 1 <= after_line:
            continue
        if node.type in _COND_TYPES:
            cond = node.child_by_field_name('condition')
            if cond:
                for n in _walk(cond):
                    if n.type == 'identifier' and node_text(n, source) == var_name:
                        return True
        elif node.type == 'return_statement':
            for n in _walk(node):
                if n.type == 'identifier' and node_text(n, source) == var_name:
                    return True
    return False


def _g2_size_identifiers(arg_node, source):
    """
    Return the set of variable-name identifiers in a size argument expression,
    skipping identifiers inside sizeof() subexpressions (type/field names) and
    numeric/character/string literals.  An empty set means the size is a
    compile-time constant and needs no runtime validation.
    """
    names = set()
    stack = [arg_node]
    while stack:
        n = stack.pop()
        if n.type == 'sizeof_expression':
            continue   # don't descend — contents are type names, not variables
        if n.type in ('number_literal', 'char_literal', 'string_literal'):
            continue
        if n.type == 'identifier':
            names.add(node_text(n, source))
        else:
            stack.extend(n.children)
    return names


def _scan_fn_copy_user(fn_body, fn_name, source, filepath, cats):
    """
    Scan one function for Category G1 (retval unchecked) and/or G2
    (unvalidated size argument).  cats is the active category set.
    """
    do_g1 = 'G1' in cats
    do_g2 = 'G2' in cats
    findings = []

    for node in _walk(fn_body):
        if node.type != 'call_expression':
            continue
        callee = _g_get_callee(node, source)
        if callee not in _COPY_USER_FNS:
            continue

        call_line    = node.start_point[0] + 1
        call_snippet = get_source_line(source, call_line)
        args         = _arg_nodes(node)
        parent       = node.parent
        if parent is None:
            continue

        # ── G1: return value not checked ─────────────────────────────────────
        if do_g1:
            g1_role = None
            g1_var  = ''

            if parent.type == 'expression_statement':
                # copy_from_user(...);  — return value discarded entirely
                g1_role = 'retval_discarded'

            elif parent.type == 'assignment_expression':
                # rc = copy_from_user(...);  — assigned in a statement
                gp = parent.parent
                if gp and gp.type == 'expression_statement':
                    lhs = parent.child_by_field_name('left')
                    if lhs is not None:
                        g1_var = node_text(lhs, source)
                        if not _g1_retval_checked(fn_body, g1_var, call_line, source):
                            g1_role = 'retval_unchecked'

            elif parent.type == 'init_declarator':
                # int rc = copy_from_user(...);
                decl = parent.child_by_field_name('declarator')
                if decl is not None:
                    while decl.type == 'pointer_declarator':
                        decl = decl.child_by_field_name('declarator') or decl
                        break
                    g1_var = node_text(decl, source)
                    if not _g1_retval_checked(fn_body, g1_var, call_line, source):
                        g1_role = 'retval_unchecked'
            # else: call is used directly in a condition or return → checked

            if g1_role == 'retval_discarded':
                findings.append({
                    'function':        fn_name,
                    'file':            str(filepath),
                    'category':        'G1',
                    'severity':        'medium',
                    'taint_source_fn': callee,
                    'tainted_var':     '',
                    'taint_line':      call_line,
                    'taint_snippet':   call_snippet,
                    'sink_fn':         callee,
                    'sink_line':       call_line,
                    'sink_snippet':    call_snippet,
                    'sink_arg_index':  -1,
                    'sink_arg_role':   'retval_discarded',
                    'possibly_guarded': False,
                    'propagation':     'intra',
                    'reason': (
                        f"{callee}() return value discarded — partial copy silently "
                        f"treated as success (returns bytes NOT copied; non-zero = fault)"
                    ),
                })

            elif g1_role == 'retval_unchecked':
                findings.append({
                    'function':        fn_name,
                    'file':            str(filepath),
                    'category':        'G1',
                    'severity':        'medium',
                    'taint_source_fn': callee,
                    'tainted_var':     g1_var,
                    'taint_line':      call_line,
                    'taint_snippet':   call_snippet,
                    'sink_fn':         callee,
                    'sink_line':       call_line,
                    'sink_snippet':    call_snippet,
                    'sink_arg_index':  -1,
                    'sink_arg_role':   'retval_unchecked',
                    'possibly_guarded': False,
                    'propagation':     'intra',
                    'reason': (
                        f"{g1_var} = {callee}() return value assigned but never "
                        f"checked against zero — partial copy silently treated as success"
                    ),
                })

        # ── G2: size argument not validated before use ────────────────────────
        if do_g2:
            size_idx = _COPY_USER_SIZE_ARG.get(callee)
            if size_idx is not None and size_idx < len(args):
                size_arg  = args[size_idx]
                size_vars = _g2_size_identifiers(size_arg, source)
                if size_vars:
                    fn_start = fn_body.start_point[0] + 1
                    guarded  = _find_guards_between(
                        fn_body, size_vars, fn_start - 1, call_line, source,
                        _build_local_signed(fn_body, source), sink_expr=size_arg,
                    )
                    if not guarded.found:
                        size_text = node_text(size_arg, source)
                        findings.append({
                            'function':        fn_name,
                            'file':            str(filepath),
                            'category':        'G2',
                            'severity':        'medium',
                            'taint_source_fn': callee,
                            'tainted_var':     size_text,
                            'taint_line':      call_line,
                            'taint_snippet':   call_snippet,
                            'sink_fn':         callee,
                            'sink_line':       call_line,
                            'sink_snippet':    call_snippet,
                            'sink_arg_index':  size_idx,
                            'sink_arg_role':   'unvalidated_size',
                            'possibly_guarded': False,
                            'propagation':     'intra',
                            'reason': (
                                f"size argument {size_text!r} to {callee}() not "
                                f"validated against buffer capacity before use"
                            ),
                        })

    return findings


def scan_copy_user_files(source_paths, cats, verbose=False):
    """
    Scan source files for Categories G1 (retval unchecked) and/or G2
    (unvalidated size argument).  cats: iterable containing 'G1' and/or 'G2'.
    Returns list of finding dicts in the same schema as scan_files().
    """
    from kernel_analysis.parsers.c_parser import parse_file, find_functions

    cats = set(cats)
    all_findings = []
    for path in source_paths:
        try:
            tree, source = parse_file(path)
        except Exception as e:
            if verbose:
                print(f"  [skip {path}: {e}]")
            continue
        for fn in find_functions(tree, source):
            all_findings.extend(
                _scan_fn_copy_user(fn['body'], fn['name'], source, path, cats)
            )
    return all_findings


# ---------------------------------------------------------------------------
# Category G3: kmalloc'd struct with unzeroed padding → copy_to_user infoleak
# ---------------------------------------------------------------------------

# Allocators that explicitly zero the allocated memory (padding included).
_ZEROING_ALLOC_FNS = frozenset({
    'kzalloc', 'kvzalloc', 'vzalloc', 'kzalloc_node', 'devm_kzalloc',
})

# Values that indicate a zero fill in memset's second argument.
_ZERO_FILL_VALS = frozenset({'0', "'\\0'", '0U', '0UL', '(u8)0'})


def scan_g3(fn_name, fn_body, source, filepath):
    """
    Category G3: struct allocated with kmalloc (unzeroed) then passed to
    copy_to_user, potentially exposing padding bytes as an infoleak.

    Detection criteria (all must hold):
    1. ptr allocated by a non-zeroing allocator (kmalloc family, not kzalloc).
    2. No memset(ptr, 0, ...) call between the allocation and the copy.
    3. At least one ptr->field write (indicates struct-field usage pattern,
       distinguishing struct copies from raw buffer copies).
    4. copy_to_user(dst, ptr, ...) call after the allocation.

    kzalloc / memset(ptr, 0, ...) are sufficient safeguards because they
    zero padding bytes as well as named fields.
    """
    allocs = {}         # var -> {'zeroed': bool, 'line': int, 'fn': str, 'snippet': str}
    memsets = {}        # var -> zeroing_line (first memset(var, 0, ...) seen)
    field_writes = {}   # var -> first_write_line
    copies = []         # (src_var, copy_line, copy_snippet, copy_fn)

    for node in _walk(fn_body):
        nline = node.start_point[0] + 1

        # ── allocation in init_declarator: struct T *ptr = kmalloc(...) ──
        if node.type == 'declaration':
            for child in node.children:
                if child.type != 'init_declarator' or len(child.children) < 3:
                    continue
                decl = child.children[0]
                if decl.type != 'pointer_declarator':
                    continue
                ident = next(
                    (node_text(n, source) for n in _walk(decl) if n.type == 'identifier'),
                    None,
                )
                if ident is None:
                    continue
                rhs = _peel_casts(child.children[2])
                if rhs and rhs.type == 'call_expression':
                    fn_nm = _g_get_callee(rhs, source)
                    if fn_nm in _ALLOC_FNS:
                        allocs[ident] = {
                            'zeroed': fn_nm in _ZEROING_ALLOC_FNS,
                            'line':   nline,
                            'fn':     fn_nm,
                            'snippet': get_source_line(source, nline),
                        }

        elif node.type == 'assignment_expression':
            lhs = node.child_by_field_name('left')
            rhs_raw = node.child_by_field_name('right')
            if lhs is None or rhs_raw is None:
                continue

            # ── allocation via assignment: ptr = kmalloc(...) ──
            if lhs.type == 'identifier':
                var = node_text(lhs, source)
                rhs = _peel_casts(rhs_raw)
                if rhs and rhs.type == 'call_expression':
                    fn_nm = _g_get_callee(rhs, source)
                    if fn_nm in _ALLOC_FNS:
                        allocs[var] = {
                            'zeroed': fn_nm in _ZEROING_ALLOC_FNS,
                            'line':   nline,
                            'fn':     fn_nm,
                            'snippet': get_source_line(source, nline),
                        }

            # ── field write: ptr->field = value ──
            if lhs.type == 'field_expression':
                obj = lhs.child_by_field_name('argument')
                if obj and obj.type == 'identifier':
                    ptr_var = node_text(obj, source)
                    if ptr_var not in field_writes:
                        field_writes[ptr_var] = nline

        elif node.type == 'call_expression':
            fn_nm = _g_get_callee(node, source)
            args = _arg_nodes(node)

            # ── memset(ptr, 0, size) → marks ptr as zeroed ──
            if fn_nm == 'memset' and len(args) >= 2:
                ptr_arg = _peel_casts(args[0])
                fill_text = node_text(args[1], source).strip()
                if (ptr_arg and ptr_arg.type == 'identifier'
                        and fill_text in _ZERO_FILL_VALS):
                    var = node_text(ptr_arg, source)
                    if var not in memsets:
                        memsets[var] = nline

            # ── copy_to_user(dst, src, size) → potential G3 sink ──
            if fn_nm in ('copy_to_user', '__copy_to_user') and len(args) >= 2:
                src_arg = _peel_casts(args[1])
                if src_arg and src_arg.type == 'identifier':
                    copies.append((node_text(src_arg, source), nline,
                                   get_source_line(source, nline), fn_nm))

    findings = []
    for src_var, copy_line, copy_snippet, copy_fn in copies:
        if src_var not in allocs:
            continue
        info = allocs[src_var]
        if info['line'] >= copy_line:
            continue  # allocation after copy — skip

        if info['zeroed']:
            continue  # kzalloc etc. zeroes padding — safe

        if src_var in memsets and memsets[src_var] < copy_line:
            continue  # explicit memset(ptr, 0, ...) before copy — safe

        # Require at least one field write before the copy (struct usage pattern).
        if src_var not in field_writes or field_writes[src_var] >= copy_line:
            continue

        findings.append({
            'function':         fn_name,
            'file':             str(filepath),
            'category':         'G3',
            'severity':         'medium',
            'taint_source_fn':  info['fn'],
            'tainted_var':      src_var,
            'taint_line':       info['line'],
            'taint_snippet':    info['snippet'],
            'sink_fn':          copy_fn,
            'sink_line':        copy_line,
            'sink_snippet':     copy_snippet,
            'sink_arg_index':   1,
            'sink_arg_role':    'g3_src_ptr',
            'possibly_guarded': False,
            'guard_kind':       '',
            'reason': (
                f"{src_var} allocated with {info['fn']}() (unzeroed) "
                f"and passed to {copy_fn}(); struct padding bytes "
                f"between fields may expose stale kernel memory to userspace"
            ),
        })

    return findings


def scan_g3_files(source_paths, verbose=False):
    """Scan source files for Category G3 (kmalloc + copy_to_user infoleak)."""
    from kernel_analysis.parsers.c_parser import parse_file, find_functions

    all_findings = []
    for path in source_paths:
        try:
            tree, source = parse_file(path)
        except Exception as e:
            if verbose:
                print(f"  [skip {path}: {e}]")
            continue
        for fn in find_functions(tree, source):
            all_findings.extend(scan_g3(fn['name'], fn['body'], source, path))
    return all_findings
