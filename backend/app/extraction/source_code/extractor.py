"""Conservative lexical C/C++ extractor. Not a compiler and not a vulnerability finder."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from app.extraction.source_code.evidence import make_evidence
from app.extraction.source_code.ids import entity_id, normalize_file, unique
from app.extraction.source_code.lexer import MaskedSource, mask_source, offset_to_line
from app.extraction.source_code.models import (
    DeclarationDefinition,
    InterfaceIndicator,
    NetworkEndpointFact,
    PeripheralOwnershipFact,
    ProtocolConstantFact,
    ProtocolIndicator,
    SecurityApiIndicator,
    SourceCall,
    SourceCodeIR,
    SourceDeclaration,
    SourceFunction,
    SourceInclude,
    SourceStructuralUnit,
    SourceVariable,
    StorageOperationFact,
)
from app.model.evidence import Evidence

_EXTENSIONS = {".c", ".cc", ".cpp", ".h", ".hpp"}
_CONTROL = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "do",
        "else",
        "return",
        "sizeof",
        "typeof",
        "case",
        "catch",
        "static_assert",
    }
)
_FUNC_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:static|extern|inline|constexpr|virtual)\s+)*"
    r"((?:[A-Za-z_][\w:]*\s*[\*&]*\s+)+)"
    r"([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*\{"
)
_DECL_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:static|extern|inline|constexpr|virtual)\s+)*"
    r"((?:[A-Za-z_][\w:]*\s*[\*&]*\s+)+)"
    r"([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*;"
)
_NS_RE = re.compile(r"(?m)^[ \t]*namespace\s+([A-Za-z_]\w*)\s*\{")
_CLASS_RE = re.compile(r"(?m)^[ \t]*class\s+([A-Za-z_]\w*)(?:\s*:[^{]+)?\s*\{")
_STRUCT_RE = re.compile(r"(?m)^[ \t]*struct\s+([A-Za-z_]\w*)(?:\s*:[^{]+)?\s*\{")
_ENUM_RE = re.compile(r"(?m)^[ \t]*enum\s+(?:class\s+)?([A-Za-z_]\w*)\s*\{")
_KIND_RANK = {
    "class": 0,
    "struct": 1,
    "enum": 2,
    "namespace": 3,
    "header": 4,
    "translation_unit": 5,
}
_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_INCLUDE_RE = re.compile(r'(?m)^[ \t]*#[ \t]*include[ \t]+[<"]([^>"]+)[>"]')
_BUFFER_RE = re.compile(r"\b(char|uint8_t|unsigned\s+char)\s+([A-Za-z_]\w*)\s*\[\s*\d+\s*\]")
_MMIO_VOLATILE_RE = re.compile(
    r"\bvolatile\s+(?:const\s+)?(?:uint(?:8|16|32|64)_t|unsigned|int)\s+(?:\*\s*)?([A-Za-z_]\w*)"
)
_MMIO_MACRO_RE = re.compile(r"(?m)^[ \t]*#[ \t]*define[ \t]+(\w*(?:REG|MMIO)\w*)")
_DEFINE_NAME_RE = re.compile(r"(?m)^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)")
_NET_OP_RE = re.compile(r"(?<!SSL_)(?<!TLS_)\b(socket|bind|listen|accept|connect)\s*\(")
_ASSOC_CALL_RE = re.compile(
    r"(?<!SSL_)(?<!TLS_)\b(socket|bind|listen|accept|connect|mqtt\w*|https\w*|"
    r"http(?:_[A-Za-z0-9]+)?|spi\w*|i2c\w*|uart\w*|jtag\w*|gpio\w*|dma\w*|flash_\w+)\s*\(",
    re.IGNORECASE,
)
_FLASH_CALL_RE = re.compile(r"\b(flash_erase\w*|flash_write\w*)\s*\(")
_FW_NAME_RE = re.compile(r"(firmware|update|bootloader)", re.IGNORECASE)
_STRING_LIT_RE = re.compile(r'"((?:\\.|[^"\\])*)"')
_HEX_RE = re.compile(r"\b0x[0-9A-Fa-f]+\b")
_IDENT_RE = re.compile(r"\b[A-Za-z_]\w*\b")
_ADDR_RE = re.compile(r"\b(?:\d{1,3}(?:\.\d{1,3}){3}|localhost)\b", re.IGNORECASE)
_PROTO_IN_STRING_RE = re.compile(r"\b(mqtt|https|http)\b", re.IGNORECASE)
_ASSIGN_LHS_RE = re.compile(r"\b([A-Za-z_]\w*)\s*=")
_COMMENT_TAIL_RE = re.compile(r"/\*.*?\*/|//.*$")

_INTERFACE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("network", re.compile(r"\b(socket|bind|listen|accept)\s*\(")),
    ("network", re.compile(r"(?<!SSL_)(?<!TLS_)\bconnect\s*\(")),
    ("uart", re.compile(r"\b(uart\w*|serial\w*)\b")),
    ("spi", re.compile(r"\bspi(?:_[A-Za-z0-9]+)*\b")),
    ("i2c", re.compile(r"\bi2c(?:_[A-Za-z0-9]+)*\b")),
    ("jtag", re.compile(r"\b(jtag\w*|debug_probe)\b")),
    ("gpio", re.compile(r"\bgpio\w*\b")),
    ("dma", re.compile(r"\bdma(?:_[A-Za-z0-9]+)*\b")),
)
_PROTOCOL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("mqtt", re.compile(r"\bmqtt\w*\b", re.IGNORECASE)),
    ("https", re.compile(r"\bhttps\w*\b", re.IGNORECASE)),
    ("http", re.compile(r"\bhttp(?:_[A-Za-z0-9]+)?\b", re.IGNORECASE)),
)
_SECURITY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("string_copy", re.compile(r"\b(strcpy|strncpy|strcat|sprintf)\s*\(")),
    ("memory_copy", re.compile(r"\b(memcpy|memmove)\s*\(")),
    ("memory_allocation", re.compile(r"\b(malloc|calloc|realloc|free)\s*\(")),
    ("tls", re.compile(r"\b(SSL_\w+|TLS_\w+)\s*\(")),
    ("crypto", re.compile(r"\b(AES_\w+|SHA\w*_?\w*)\s*\(")),
    ("authentication", re.compile(r"\b(authenticate|authn_\w+)\s*\(")),
    ("signature_verify", re.compile(r"\b(verify_signature|signature_verify)\s*\(")),
    ("firmware_verify", re.compile(r"\b(firmware_verify|verify_firmware)\s*\(")),
    ("secure_boot_ref", re.compile(r"\bsecure_boot\w*\b")),
    ("flash_erase", re.compile(r"\bflash_erase\w*\s*\(")),
    ("flash_write", re.compile(r"\bflash_write\w*\s*\(")),
)
_WARNINGS = (
    "Lexical/structural extractor only; not a C/C++ compiler or full AST.",
    "Comments and string literals are ignored for matching operations.",
    "Caller/callee edges are same-file syntactic calls, not taint or data flow.",
    "String and macro constants are recorded only when they appear as arguments of a recognized operation.",
)
_LIMITATIONS = (
    "Source-code extraction records observed implementation facts; it does not by itself establish vulnerabilities or security properties.",
    "Structural units (files, namespaces, classes, structs, enums) are source syntax, not architecture identity.",
    "Declaration/definition links require an exact unique identifier; overloads stay unresolved.",
    "SPI is not DMA; JTAG/UART are not FI or glitching; SSL_connect is not confirmed encryption; strcpy is not a confirmed overflow.",
    "socket/connect do not establish internet exposure, authentication, or encryption.",
    "MMIO is recognized only from volatile register declarations or REG/MMIO macros, not from arbitrary pointer writes.",
)
_BUCKETS = (
    "functions",
    "variables",
    "calls",
    "includes",
    "interface_indicators",
    "protocol_indicators",
    "security_api_indicators",
    "network_operations",
    "peripheral_operations",
    "storage_operations",
    "protocol_constants",
    "structural_units",
    "declarations",
    "declaration_definitions",
)


def extract_file(relative: str, text: str, used_ids: set[str], catalog: list[Evidence]) -> dict[str, list]:
    source = mask_source(text)
    macros = _macros(source)
    units = _structural_units(relative, source, used_ids, catalog)
    functions = _functions(relative, source, units, used_ids, catalog)
    declarations = _declarations(relative, source, units, used_ids, catalog)
    _fill_members(units, functions)
    calls = _calls(relative, source, functions, used_ids, catalog)
    variables = _buffers(relative, source, functions, used_ids, catalog)
    interfaces = _interfaces(relative, source, functions, used_ids, catalog)
    protocols = _protocols(relative, source, functions, used_ids, catalog)
    security = _security(relative, source, functions, used_ids, catalog)
    network = _network_ops(relative, source, functions, macros, used_ids, catalog)
    peripheral = _peripheral_ops(relative, source, functions, macros, used_ids, catalog)
    storage = _storage_ops(relative, source, functions, used_ids, catalog)
    constants = _protocol_constants(relative, source, functions, macros, network + peripheral + storage, used_ids, catalog)
    _fill_containment(functions, interfaces, calls, network, peripheral, storage, constants)
    return {
        "functions": functions,
        "variables": variables,
        "calls": calls,
        "includes": _includes(relative, source, used_ids, catalog),
        "interface_indicators": interfaces,
        "protocol_indicators": protocols,
        "security_api_indicators": security,
        "network_operations": network,
        "peripheral_operations": peripheral,
        "storage_operations": storage,
        "protocol_constants": constants,
        "structural_units": units,
        "declarations": declarations,
        "declaration_definitions": [],
    }


def extract_source_tree(root: Path) -> SourceCodeIR:
    root = root.resolve()
    files = sorted(
        path for path in root.rglob("*") if path.is_file() and path.suffix.lower() in _EXTENSIONS
    )
    used_ids: set[str] = set()
    catalog: list[Evidence] = []
    buckets: dict[str, list] = {key: [] for key in _BUCKETS}
    analyzed: list[str] = []
    for path in files:
        relative = normalize_file(path.relative_to(root))
        analyzed.append(relative)
        extracted = extract_file(relative, path.read_text(encoding="utf-8", errors="replace"), used_ids, catalog)
        for key, items in extracted.items():
            buckets[key].extend(items)
    _resolve_includes(buckets["includes"], analyzed)
    links, unresolved = _link_declarations(buckets["declarations"], buckets["functions"], used_ids)
    buckets["declaration_definitions"] = links
    evidence = _dedupe_evidence(catalog)
    return SourceCodeIR(
        artifact_root=root.name,
        files_analyzed=analyzed,
        functions=_sort(buckets["functions"], "id"),
        variables=_sort(buckets["variables"], "id"),
        calls=_sort(buckets["calls"], "id"),
        includes=_sort(buckets["includes"], "id"),
        interface_indicators=_sort(buckets["interface_indicators"], "id"),
        protocol_indicators=_sort(buckets["protocol_indicators"], "id"),
        security_api_indicators=_sort(buckets["security_api_indicators"], "id"),
        network_operations=_sort(buckets["network_operations"], "id"),
        peripheral_operations=_sort(buckets["peripheral_operations"], "id"),
        storage_operations=_sort(buckets["storage_operations"], "id"),
        protocol_constants=_sort(buckets["protocol_constants"], "id"),
        structural_units=_sort(buckets["structural_units"], "id"),
        declarations=_sort(buckets["declarations"], "id"),
        declaration_definitions=_sort(buckets["declaration_definitions"], "id"),
        unresolved=sorted(set(unresolved)),
        evidence=_sort(evidence, "id"),
        warnings=list(_WARNINGS),
        limitations=list(_LIMITATIONS),
    )


def _sort(items: list, field: str) -> list:
    return sorted(items, key=lambda item: (getattr(item, "file", ""), getattr(item, "line_start", 0), getattr(item, field)))


def _dedupe_evidence(items: list[Evidence]) -> list[Evidence]:
    seen: dict[str, Evidence] = {}
    for item in items:
        seen.setdefault(item.id, item)
    return list(seen.values())


def _add_evidence(relative: str, source: MaskedSource, start: int, end: int, catalog: list[Evidence]) -> str:
    item = make_evidence(relative, source, start, end)
    catalog.append(item)
    return item.id


def _match_end_line(source: MaskedSource, brace_offset: int) -> int:
    depth = 0
    for index in range(brace_offset, len(source.masked)):
        ch = source.masked[index]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return offset_to_line(source.masked, index)
    return offset_to_line(source.masked, brace_offset)


def _innermost_unit(units: list[SourceStructuralUnit], line: int) -> SourceStructuralUnit | None:
    enclosing = [
        item
        for item in units
        if item.line_start <= line <= item.line_end
    ]
    if not enclosing:
        return None
    return min(enclosing, key=lambda item: (_KIND_RANK.get(item.kind, 9), item.line_end - item.line_start, -item.line_start))


def _structural_units(
    relative: str,
    source: MaskedSource,
    used_ids: set[str],
    catalog: list[Evidence],
) -> list[SourceStructuralUnit]:
    last = max(len(source.lines), 1)
    kind = "header" if Path(relative).suffix.lower() in {".h", ".hpp"} else "translation_unit"
    evid = _add_evidence(relative, source, 1, 1, catalog)
    ident = unique(entity_id("src_su", relative, kind), used_ids)
    rows = [
        SourceStructuralUnit(
            id=ident,
            kind=kind,  # type: ignore[arg-type]
            name=relative,
            file=relative,
            line_start=1,
            line_end=last,
            parent_id=None,
            evidence=[evid],
        )
    ]
    nested: list[SourceStructuralUnit] = []
    for label, pattern in (
        ("namespace", _NS_RE),
        ("class", _CLASS_RE),
        ("struct", _STRUCT_RE),
        ("enum", _ENUM_RE),
    ):
        for match in pattern.finditer(source.masked):
            name = match.group(1)
            start = offset_to_line(source.masked, match.start())
            brace = source.masked.find("{", match.start())
            if brace < 0:
                continue
            end = _match_end_line(source, brace)
            evid = _add_evidence(relative, source, start, start, catalog)
            ident = unique(entity_id("src_su", relative, label, name, str(start)), used_ids)
            nested.append(
                SourceStructuralUnit(
                    id=ident,
                    kind=label,  # type: ignore[arg-type]
                    name=name,
                    file=relative,
                    line_start=start,
                    line_end=end,
                    parent_id=None,
                    evidence=[evid],
                )
            )
    nested.sort(key=lambda item: (item.line_end - item.line_start, item.line_start, item.id))
    for item in nested:
        outer = [unit for unit in (*rows, *nested) if unit.id != item.id and unit.line_start <= item.line_start and item.line_end <= unit.line_end]
        parent = min(outer, key=lambda unit: (_KIND_RANK.get(unit.kind, 9), unit.line_end - unit.line_start, -unit.line_start)) if outer else rows[0]
        item.parent_id = parent.id
        parent.member_ids.append(item.id)
    rows.extend(nested)
    for unit in rows:
        unit.member_ids = sorted(set(unit.member_ids))
    return rows


def _declarations(
    relative: str,
    source: MaskedSource,
    units: list[SourceStructuralUnit],
    used_ids: set[str],
    catalog: list[Evidence],
) -> list[SourceDeclaration]:
    rows: list[SourceDeclaration] = []
    for match in _DECL_RE.finditer(source.masked):
        name = match.group(2)
        if name in _CONTROL:
            continue
        line = offset_to_line(source.masked, match.start())
        parent = _innermost_unit(units, line)
        evid = _add_evidence(relative, source, line, line, catalog)
        ident = unique(entity_id("src_decl", relative, name, str(line)), used_ids)
        rows.append(
            SourceDeclaration(
                id=ident,
                name=name,
                file=relative,
                line_start=line,
                line_end=line,
                structural_parent_id=parent.id if parent else None,
                evidence=[evid],
            )
        )
    return rows


def _fill_members(units: list[SourceStructuralUnit], functions: list[SourceFunction]) -> None:
    by_id = {item.id: item for item in units}
    for function in functions:
        parent = by_id.get(function.structural_parent_id or "")
        if parent and function.id not in parent.member_ids:
            parent.member_ids.append(function.id)
    for unit in units:
        unit.member_ids = sorted(set(unit.member_ids))


def _resolve_includes(includes: list[SourceInclude], analyzed: list[str]) -> None:
    by_name: dict[str, list[str]] = defaultdict(list)
    for path in analyzed:
        by_name[Path(path).name].append(path)
        by_name[path].append(path)
    for item in includes:
        token = item.header.replace("\\", "/")
        matches = by_name.get(token) or by_name.get(Path(token).name, [])
        unique_paths = sorted(set(matches))
        if len(unique_paths) == 1:
            item.resolved_file = unique_paths[0]


def _link_declarations(
    declarations: list[SourceDeclaration],
    functions: list[SourceFunction],
    used_ids: set[str],
) -> tuple[list[DeclarationDefinition], list[str]]:
    decls: dict[str, list[SourceDeclaration]] = defaultdict(list)
    defs: dict[str, list[SourceFunction]] = defaultdict(list)
    for item in declarations:
        decls[item.name].append(item)
    for item in functions:
        defs[item.name].append(item)
    links: list[DeclarationDefinition] = []
    unresolved: list[str] = []
    names = sorted(set(decls) | set(defs))
    for name in names:
        left = decls.get(name, [])
        right = defs.get(name, [])
        if len(left) == 1 and len(right) == 1:
            declaration = left[0]
            definition = right[0]
            ident = unique(entity_id("src_link", name, declaration.file, definition.file), used_ids)
            links.append(
                DeclarationDefinition(
                    id=ident,
                    name=name,
                    declaration_id=declaration.id,
                    definition_id=definition.id,
                    declaration_file=declaration.file,
                    definition_file=definition.file,
                    evidence=list(declaration.evidence),
                )
            )
        elif left and right:
            unresolved.append(f"ambiguous declaration/definition identifier {name}")
    return links, unresolved


def _owner(functions: list[SourceFunction], line: int) -> tuple[str | None, str | None]:
    item = _enclosing(functions, line)
    if item is None:
        return None, None
    return item.id, item.name


def _functions(
    relative: str,
    source: MaskedSource,
    units: list[SourceStructuralUnit],
    used_ids: set[str],
    catalog: list[Evidence],
) -> list[SourceFunction]:
    rows: list[SourceFunction] = []
    for match in _FUNC_RE.finditer(source.masked):
        name = match.group(2)
        if name in _CONTROL:
            continue
        start = offset_to_line(source.masked, match.start())
        brace = match.end() - 1
        end = _match_end_line(source, brace)
        params = _params(match.group(3))
        ret = re.sub(r"\s+", " ", match.group(1)).strip() or None
        evid = _add_evidence(relative, source, start, start, catalog)
        ident = unique(entity_id("src_fn", relative, name), used_ids)
        parent = _innermost_unit(units, start)
        rows.append(
            SourceFunction(
                id=ident,
                name=name,
                file=relative,
                line_start=start,
                line_end=end,
                parent_module=relative,
                parent_component=relative,
                structural_parent_id=parent.id if parent else None,
                parameters=params,
                return_type=ret,
                evidence=[evid],
            )
        )
    return rows


def _params(raw: str) -> list[str]:
    text = raw.strip()
    if not text or text == "void":
        return []
    names: list[str] = []
    for part in text.split(","):
        found = re.findall(r"[A-Za-z_]\w*", part)
        if found and found[-1] not in {"const", "volatile", "struct", "enum"}:
            names.append(found[-1])
    return names


def _enclosing(functions: list[SourceFunction], line: int) -> SourceFunction | None:
    for item in functions:
        if item.line_start <= line <= item.line_end:
            return item
    return None


def _calls(
    relative: str,
    source: MaskedSource,
    functions: list[SourceFunction],
    used_ids: set[str],
    catalog: list[Evidence],
) -> list[SourceCall]:
    rows: list[SourceCall] = []
    for match in _CALL_RE.finditer(source.masked):
        callee = match.group(1)
        if callee in _CONTROL:
            continue
        line = offset_to_line(source.masked, match.start())
        caller = _enclosing(functions, line)
        if caller is None:
            continue
        if callee == caller.name and line == caller.line_start:
            continue
        evid = _add_evidence(relative, source, line, line, catalog)
        ident = unique(entity_id("src_call", relative, str(line)), used_ids)
        rows.append(
            SourceCall(
                id=ident,
                caller=caller.name,
                callee=callee,
                caller_function_id=caller.id,
                file=relative,
                line_start=line,
                line_end=line,
                evidence=[evid],
            )
        )
    return rows


def _buffers(
    relative: str,
    source: MaskedSource,
    functions: list[SourceFunction],
    used_ids: set[str],
    catalog: list[Evidence],
) -> list[SourceVariable]:
    rows: list[SourceVariable] = []
    for match in _BUFFER_RE.finditer(source.masked):
        name = match.group(2)
        line = offset_to_line(source.masked, match.start())
        owner = _enclosing(functions, line)
        evid = _add_evidence(relative, source, line, line, catalog)
        ident = unique(entity_id("src_var", relative, name), used_ids)
        rows.append(
            SourceVariable(
                id=ident,
                name=name,
                type=re.sub(r"\s+", " ", match.group(1)),
                scope="function" if owner else "file",
                file=relative,
                line_start=line,
                line_end=line,
                function_id=owner.id if owner else None,
                function_name=owner.name if owner else None,
                evidence=[evid],
            )
        )
    return rows


def _includes(relative: str, source: MaskedSource, used_ids: set[str], catalog: list[Evidence]) -> list[SourceInclude]:
    rows: list[SourceInclude] = []
    for match in _INCLUDE_RE.finditer(source.original):
        header = match.group(1)
        line = offset_to_line(source.masked, match.start())
        evid = _add_evidence(relative, source, line, line, catalog)
        ident = unique(entity_id("src_inc", relative, header), used_ids)
        rows.append(
            SourceInclude(
                id=ident,
                header=header,
                file=relative,
                line_start=line,
                line_end=line,
                evidence=[evid],
            )
        )
    return rows


def _hit(kind: str, token: str, relative: str, line: int, source: MaskedSource, used_ids: set[str], catalog: list[Evidence], prefix: str):
    evid = _add_evidence(relative, source, line, line, catalog)
    ident = unique(entity_id(prefix, relative, kind, token, str(line)), used_ids)
    return ident, evid, token


def _interfaces(
    relative: str,
    source: MaskedSource,
    functions: list[SourceFunction],
    used_ids: set[str],
    catalog: list[Evidence],
) -> list[InterfaceIndicator]:
    rows: list[InterfaceIndicator] = []
    seen: set[tuple[str, int, str]] = set()
    for kind, pattern in _INTERFACE_PATTERNS:
        for match in pattern.finditer(source.masked):
            token = match.group(0).split("(")[0].strip()
            line = offset_to_line(source.masked, match.start())
            key = (kind, line, token)
            if key in seen:
                continue
            seen.add(key)
            ident, evid, token = _hit(kind, token, relative, line, source, used_ids, catalog, "src_iface")
            fn_id, fn_name = _owner(functions, line)
            rows.append(
                InterfaceIndicator(
                    id=ident,
                    kind=kind,  # type: ignore[arg-type]
                    token=token,
                    file=relative,
                    line_start=line,
                    line_end=line,
                    function_id=fn_id,
                    function_name=fn_name,
                    evidence=[evid],
                )
            )
    for match in _MMIO_VOLATILE_RE.finditer(source.masked):
        line = offset_to_line(source.masked, match.start())
        token = match.group(1)
        key = ("mmio", line, token)
        if key in seen:
            continue
        seen.add(key)
        ident, evid, token = _hit("mmio", token, relative, line, source, used_ids, catalog, "src_iface")
        fn_id, fn_name = _owner(functions, line)
        rows.append(
            InterfaceIndicator(
                id=ident,
                kind="mmio",
                token=token,
                file=relative,
                line_start=line,
                line_end=line,
                function_id=fn_id,
                function_name=fn_name,
                evidence=[evid],
            )
        )
    for match in _MMIO_MACRO_RE.finditer(source.masked):
        line = offset_to_line(source.masked, match.start())
        token = match.group(1)
        key = ("mmio", line, token)
        if key in seen:
            continue
        seen.add(key)
        ident, evid, token = _hit("mmio", token, relative, line, source, used_ids, catalog, "src_iface")
        fn_id, fn_name = _owner(functions, line)
        rows.append(
            InterfaceIndicator(
                id=ident,
                kind="mmio",
                token=token,
                file=relative,
                line_start=line,
                line_end=line,
                function_id=fn_id,
                function_name=fn_name,
                evidence=[evid],
            )
        )
    return rows


def _protocols(
    relative: str,
    source: MaskedSource,
    functions: list[SourceFunction],
    used_ids: set[str],
    catalog: list[Evidence],
) -> list[ProtocolIndicator]:
    rows: list[ProtocolIndicator] = []
    seen: set[tuple[str, int]] = set()
    for kind, pattern in _PROTOCOL_PATTERNS:
        for match in pattern.finditer(source.masked):
            token = match.group(0)
            if kind == "http" and token.lower().startswith("https"):
                continue
            line = offset_to_line(source.masked, match.start())
            key = (kind, line)
            if key in seen:
                continue
            seen.add(key)
            ident, evid, token = _hit(kind, token, relative, line, source, used_ids, catalog, "src_proto")
            fn_id, fn_name = _owner(functions, line)
            rows.append(
                ProtocolIndicator(
                    id=ident,
                    kind=kind,  # type: ignore[arg-type]
                    token=token,
                    file=relative,
                    line_start=line,
                    line_end=line,
                    function_id=fn_id,
                    function_name=fn_name,
                    evidence=[evid],
                )
            )
    return rows


def _security(
    relative: str,
    source: MaskedSource,
    functions: list[SourceFunction],
    used_ids: set[str],
    catalog: list[Evidence],
) -> list[SecurityApiIndicator]:
    rows: list[SecurityApiIndicator] = []
    seen: set[tuple[str, int, str]] = set()
    for kind, pattern in _SECURITY_PATTERNS:
        for match in pattern.finditer(source.masked):
            token = match.group(0).split("(")[0].strip()
            line = offset_to_line(source.masked, match.start())
            key = (kind, line, token)
            if key in seen:
                continue
            seen.add(key)
            ident, evid, token = _hit(kind, token, relative, line, source, used_ids, catalog, "src_secapi")
            fn_id, fn_name = _owner(functions, line)
            rows.append(
                SecurityApiIndicator(
                    id=ident,
                    kind=kind,  # type: ignore[arg-type]
                    token=token,
                    file=relative,
                    line_start=line,
                    line_end=line,
                    function_id=fn_id,
                    function_name=fn_name,
                    evidence=[evid],
                )
            )
    return rows


def _paren_span(text: str, open_paren: int) -> str:
    depth = 0
    for index in range(open_paren, len(text)):
        ch = text[index]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren : index + 1]
    return ""


def _macros(source: MaskedSource) -> dict[str, str]:
    found: dict[str, str] = {}
    for match in _DEFINE_NAME_RE.finditer(source.masked):
        name = match.group(1)
        line = offset_to_line(source.masked, match.start())
        raw = source.lines[line - 1] if 0 < line <= len(source.lines) else ""
        raw = _COMMENT_TAIL_RE.sub("", raw)
        parts = raw.split(None, 2)
        if len(parts) < 3:
            continue
        value = parts[2].strip().rstrip("\\").strip()
        if value.startswith('"') and value.endswith('"') and len(value) >= 2:
            value = value[1:-1]
        found[name] = value
    return found


def _args_after(source: MaskedSource, match: re.Match[str]) -> str:
    open_paren = source.original.find("(", match.start())
    if open_paren < 0:
        return ""
    return _paren_span(source.original, open_paren)


def _string_values(args: str) -> list[str]:
    return [item.replace('\\"', '"') for item in _STRING_LIT_RE.findall(args)]


def _protocol_from_args(args: str) -> str | None:
    for literal in _string_values(args):
        hit = _PROTO_IN_STRING_RE.search(literal)
        if hit:
            token = hit.group(1).lower()
            if token == "https":
                return "https"
            if token == "http":
                return "http"
            return "mqtt"
    return None


def _address_from_args(args: str) -> str | None:
    for literal in _string_values(args):
        hit = _ADDR_RE.search(literal)
        if hit:
            return hit.group(0)
    return None


def _port_from_args(args: str, macros: dict[str, str], address: str | None) -> tuple[str | None, str | None]:
    for ident in _IDENT_RE.findall(args):
        if "port" in ident.lower() and ident in macros:
            return macros[ident], ident
    if address is None:
        return None, None
    addr_pos = args.find(address)
    tail = args[addr_pos + len(address) :] if addr_pos >= 0 else ""
    number = re.search(r"\b(\d{1,5})\b", tail)
    if number and 1 <= int(number.group(1)) <= 65535:
        return number.group(1), None
    return None, None


def _network_ops(
    relative: str,
    source: MaskedSource,
    functions: list[SourceFunction],
    macros: dict[str, str],
    used_ids: set[str],
    catalog: list[Evidence],
) -> list[NetworkEndpointFact]:
    rows: list[NetworkEndpointFact] = []
    seen: set[tuple[int, str]] = set()
    for match in _NET_OP_RE.finditer(source.masked):
        token = match.group(1)
        line = offset_to_line(source.masked, match.start())
        key = (line, token)
        if key in seen:
            continue
        seen.add(key)
        args = _args_after(source, match)
        address = _address_from_args(args)
        port, _macro = _port_from_args(args, macros, address)
        protocol = _protocol_from_args(args)
        fn_id, fn_name = _owner(functions, line)
        evid = _add_evidence(relative, source, line, line, catalog)
        ident = unique(entity_id("src_netop", relative, token, str(line)), used_ids)
        local = address if token == "bind" else None
        remote = address if token in {"connect", "accept"} else None
        rows.append(
            NetworkEndpointFact(
                id=ident,
                operation_kind=token,  # type: ignore[arg-type]
                token=token,
                function_id=fn_id,
                function_name=fn_name,
                protocol_token=protocol,
                local_endpoint=local,
                remote_endpoint=remote,
                port=port,
                address=address,
                file=relative,
                line_start=line,
                line_end=line,
                evidence=[evid],
            )
        )
    return rows


def _peripheral_ops(
    relative: str,
    source: MaskedSource,
    functions: list[SourceFunction],
    macros: dict[str, str],
    used_ids: set[str],
    catalog: list[Evidence],
) -> list[PeripheralOwnershipFact]:
    rows: list[PeripheralOwnershipFact] = []
    seen: set[tuple[str, int, str]] = set()
    for kind, pattern in _INTERFACE_PATTERNS:
        if kind == "network":
            continue
        for match in pattern.finditer(source.masked):
            token = match.group(0).split("(")[0].strip()
            line = offset_to_line(source.masked, match.start())
            key = (kind, line, token)
            if key in seen:
                continue
            seen.add(key)
            args = _args_after(source, match) if "(" in match.group(0) or source.original.find("(", match.start(), match.start() + 80) != -1 else ""
            if not args:
                open_paren = source.original.find("(", match.start(), match.start() + len(token) + 8)
                args = _paren_span(source.original, open_paren) if open_paren >= 0 else ""
            original_line = source.lines[line - 1] if 0 < line <= len(source.lines) else ""
            lhs = _ASSIGN_LHS_RE.search(original_line)
            surrounding = lhs.group(1) if lhs else token
            device = None
            hexes = _HEX_RE.findall(args)
            if hexes:
                device = hexes[0]
            else:
                for ident in _IDENT_RE.findall(args):
                    if ident in macros and ident not in _CONTROL:
                        device = macros[ident]
                        surrounding = ident
                        break
            fn_id, fn_name = _owner(functions, line)
            evid = _add_evidence(relative, source, line, line, catalog)
            ident = unique(entity_id("src_periph", relative, kind, token, str(line)), used_ids)
            rows.append(
                PeripheralOwnershipFact(
                    id=ident,
                    operation_kind=kind,  # type: ignore[arg-type]
                    token=token,
                    function_id=fn_id,
                    function_name=fn_name,
                    device_identifier=device,
                    surrounding_identifier=surrounding,
                    file=relative,
                    line_start=line,
                    line_end=line,
                    evidence=[evid],
                )
            )
    for match in list(_MMIO_VOLATILE_RE.finditer(source.masked)) + list(_MMIO_MACRO_RE.finditer(source.masked)):
        line = offset_to_line(source.masked, match.start())
        token = match.group(1)
        key = ("mmio", line, token)
        if key in seen:
            continue
        seen.add(key)
        fn_id, fn_name = _owner(functions, line)
        evid = _add_evidence(relative, source, line, line, catalog)
        ident = unique(entity_id("src_periph", relative, "mmio", token, str(line)), used_ids)
        rows.append(
            PeripheralOwnershipFact(
                id=ident,
                operation_kind="mmio",
                token=token,
                function_id=fn_id,
                function_name=fn_name,
                device_identifier=None,
                surrounding_identifier=token,
                file=relative,
                line_start=line,
                line_end=line,
                evidence=[evid],
            )
        )
    return rows


def _storage_kind(token: str) -> str:
    lower = token.lower()
    if lower.startswith("flash_erase"):
        return "flash_erase"
    if lower.startswith("flash_write"):
        return "flash_write"
    if "bootloader" in lower:
        return "bootloader"
    if "firmware" in lower:
        return "firmware"
    return "update"


def _storage_ops(
    relative: str,
    source: MaskedSource,
    functions: list[SourceFunction],
    used_ids: set[str],
    catalog: list[Evidence],
) -> list[StorageOperationFact]:
    rows: list[StorageOperationFact] = []
    seen: set[tuple[int, str]] = set()
    for match in _FLASH_CALL_RE.finditer(source.masked):
        token = match.group(1)
        line = offset_to_line(source.masked, match.start())
        key = (line, token)
        if key in seen:
            continue
        seen.add(key)
        args = _args_after(source, match)
        idents = [item for item in _IDENT_RE.findall(args) if item not in _CONTROL]
        hexes = _HEX_RE.findall(args)
        numbers = re.findall(r"\b\d+\b", args)
        target = hexes[0] if hexes else (numbers[0] if numbers else (idents[0] if idents else None))
        fn_id, fn_name = _owner(functions, line)
        firmware_token = None
        if fn_name and _FW_NAME_RE.search(fn_name):
            firmware_token = fn_name
        evid = _add_evidence(relative, source, line, line, catalog)
        ident = unique(entity_id("src_stor", relative, token, str(line)), used_ids)
        rows.append(
            StorageOperationFact(
                id=ident,
                operation_kind=_storage_kind(token),  # type: ignore[arg-type]
                token=token,
                function_id=fn_id,
                function_name=fn_name,
                target_identifier=target,
                firmware_token=firmware_token,
                file=relative,
                line_start=line,
                line_end=line,
                evidence=[evid],
            )
        )
    for item in functions:
        if not _FW_NAME_RE.search(item.name):
            continue
        key = (item.line_start, item.name)
        if key in seen:
            continue
        seen.add(key)
        evid = item.evidence[0] if item.evidence else _add_evidence(relative, source, item.line_start, item.line_start, catalog)
        ident = unique(entity_id("src_stor", relative, item.name, str(item.line_start)), used_ids)
        rows.append(
            StorageOperationFact(
                id=ident,
                operation_kind=_storage_kind(item.name),  # type: ignore[arg-type]
                token=item.name,
                function_id=item.id,
                function_name=item.name,
                target_identifier=None,
                firmware_token=item.name,
                file=relative,
                line_start=item.line_start,
                line_end=item.line_start,
                evidence=[evid],
            )
        )
    return rows


def _nearest_op(line: int, ops: list) -> str | None:
    for item in ops:
        if item.line_start == line:
            return item.id
    return None


def _protocol_constants(
    relative: str,
    source: MaskedSource,
    functions: list[SourceFunction],
    macros: dict[str, str],
    ops: list,
    used_ids: set[str],
    catalog: list[Evidence],
) -> list[ProtocolConstantFact]:
    rows: list[ProtocolConstantFact] = []
    seen: set[tuple[int, str, str]] = set()
    for match in _ASSOC_CALL_RE.finditer(source.masked):
        token = match.group(1)
        if token.lower().startswith("ssl"):
            continue
        line = offset_to_line(source.masked, match.start())
        args = _args_after(source, match)
        if not args:
            continue
        fn_id, fn_name = _owner(functions, line)
        associated_id = _nearest_op(line, ops)
        candidates: list[tuple[str, str, str | None]] = []
        proto = _protocol_from_args(args)
        if proto:
            candidates.append(("protocol", proto, None))
        address = _address_from_args(args)
        if address:
            candidates.append(("address", address, None))
        port, port_macro = _port_from_args(args, macros, address)
        if port:
            candidates.append(("port", port, port_macro))
        for ident in _IDENT_RE.findall(args):
            if ident not in macros:
                continue
            value = macros[ident]
            if ident.lower().find("port") >= 0:
                continue
            kind = "device" if re.search(r"(spi|i2c|uart|jtag|gpio|dma)", ident, re.I) else "name"
            proto_hit = _PROTO_IN_STRING_RE.search(value)
            if proto_hit:
                kind = "protocol"
                value = proto_hit.group(1).lower()
            candidates.append((kind, value, ident))
        for kind, value, macro in candidates:
            key = (line, kind, value)
            if key in seen:
                continue
            seen.add(key)
            evid = _add_evidence(relative, source, line, line, catalog)
            ident = unique(entity_id("src_pconst", relative, kind, value, str(line)), used_ids)
            rows.append(
                ProtocolConstantFact(
                    id=ident,
                    constant_kind=kind,  # type: ignore[arg-type]
                    token=value,
                    macro_name=macro,
                    associated_operation=token,
                    associated_operation_id=associated_id,
                    function_id=fn_id,
                    function_name=fn_name,
                    file=relative,
                    line_start=line,
                    line_end=line,
                    evidence=[evid],
                )
            )
    return rows


def _fill_containment(
    functions: list[SourceFunction],
    interfaces: list[InterfaceIndicator],
    calls: list[SourceCall],
    network: list[NetworkEndpointFact],
    peripheral: list[PeripheralOwnershipFact],
    storage: list[StorageOperationFact],
    constants: list[ProtocolConstantFact],
) -> None:
    by_id = {item.id: item for item in functions}
    for iface in interfaces:
        owner = by_id.get(iface.function_id or "")
        if owner:
            owner.contained_interface_ids.append(iface.id)
    for call in calls:
        owner = by_id.get(call.caller_function_id or "")
        if owner:
            owner.contained_call_ids.append(call.id)
    for fact in (*network, *peripheral, *storage):
        owner = by_id.get(fact.function_id or "")
        if owner:
            owner.contained_operation_ids.append(fact.id)
    for const in constants:
        owner = by_id.get(const.function_id or "")
        if owner:
            owner.contained_constant_ids.append(const.id)
    for owner in functions:
        owner.contained_interface_ids = sorted(set(owner.contained_interface_ids))
        owner.contained_call_ids = sorted(set(owner.contained_call_ids))
        owner.contained_operation_ids = sorted(set(owner.contained_operation_ids))
        owner.contained_constant_ids = sorted(set(owner.contained_constant_ids))
