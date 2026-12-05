"""Plan task 4.3: call graph and entry-point detection for one snapshot.

Calls are resolved through locals, parameters, fields, static class names and interface
implementations. Spring / Jakarta / SLF4J / JDK classes are treated as documented framework
code (FAQ Q15). Anything else that cannot be resolved is recorded as a Gap, never guessed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from proofpath.languages import BY_NAME, adapter_for
from proofpath.javaindex import LAMBDA_PARAM, Call, FileIndex, MethodDecl, TypeDecl, _base_type
from proofpath.models import EntryPointKind
from proofpath.repos import Snapshot

FRAMEWORK_PREFIXES = ("java.", "javax.", "jakarta.", "org.springframework.", "org.slf4j.", "org.junit.",
                      "org.mockito.", "org.assertj.", "com.github.tomakehurst.wiremock.", "org.hamcrest.")
JAVA_LANG = {"String", "Object", "Integer", "Long", "Double", "Boolean", "Math", "System", "StringBuilder",
             "Character", "Byte", "Short", "Float", "Number", "Thread", "Class", "Enum", "Iterable", "Runnable",
             "Exception", "RuntimeException", "IllegalArgumentException", "IllegalStateException", "Record",
             "Throwable", "Error", "CharSequence", "Comparable", "StringBuffer", "Void", "Override",
             "int", "long", "double", "boolean", "char", "byte", "short", "float", "void", "var"}
MAPPINGS = {"GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT", "DeleteMapping": "DELETE",
            "PatchMapping": "PATCH", "RequestMapping": None}
LISTENERS = {"KafkaListener", "JmsListener", "RabbitListener", "EventListener", "SqsListener", "StreamListener"}
FILTER_BASES = {"OncePerRequestFilter", "GenericFilterBean", "Filter", "HttpFilter"}
BUILTIN_METHODS = {"name", "ordinal", "values", "valueOf", "compareTo", "equals", "hashCode", "toString", "getClass"}


@dataclass
class Gap:
    kind: str  # MISSING_CLASS | MISSING_IMPORT | WILDCARD_IMPORT | NO_IMPLEMENTATION | UNKNOWN_SYMBOL | METHOD_NOT_FOUND
    symbol: str
    file: str
    line: int
    detail: str
    external: bool = False  # True when the missing class is outside the snapshot's own packages (a library)

    def __str__(self) -> str:
        return f"{self.detail} ({self.file}:{self.line})"


@dataclass
class Edge:
    caller: MethodDecl
    callee: MethodDecl
    line: int
    call: Call


@dataclass
class EntryPoint:
    method: MethodDecl
    kind: EntryPointKind
    label: str
    route: Optional[str] = None
    http_method: Optional[str] = None


def mkey(m: MethodDecl) -> tuple:
    return (m.file, m.class_name, m.name, m.decl_line)


@dataclass
class CodeIndex:
    snapshot_id: str
    files: dict[str, FileIndex]
    types: dict[str, list[TypeDecl]] = field(default_factory=dict)
    type_file: dict[int, str] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    callers: dict[tuple, list[Edge]] = field(default_factory=dict)
    callees: dict[tuple, list[Edge]] = field(default_factory=dict)
    call_gaps: dict[tuple, list[tuple[Call, Gap]]] = field(default_factory=dict)  # per caller
    gaps: list[Gap] = field(default_factory=list)
    entry_points: list[EntryPoint] = field(default_factory=list)

    # ------------------------------------------------------------------ lookups
    def methods(self):
        for fi in self.files.values():
            for t in fi.types:
                yield from t.methods

    def type_of(self, m: MethodDecl) -> TypeDecl:
        return next(t for t in self.files[m.file].types if t.name == m.class_name)

    def entry_for(self, m: MethodDecl) -> Optional[EntryPoint]:
        return next((e for e in self.entry_points if mkey(e.method) == mkey(m)), None)

    def find_method(self, qualified: str) -> list[MethodDecl]:
        cls, name = qualified.rsplit(".", 1)
        return [m for m in self.methods() if m.class_name == cls and m.name == name]


def build_index(snapshot: Snapshot) -> CodeIndex:
    from proofpath.languages import index_file

    files = {}
    for f in snapshot.files():  # every source file a language adapter claims
        fi = index_file(f, snapshot.read(f)) if adapter_for(f) else None
        if fi is not None:
            files[f] = fi
    ix = CodeIndex(snapshot.snapshot_id, files)
    for path, fi in files.items():
        for t in fi.types:
            ix.types.setdefault(t.name, []).append(t)
            ix.type_file[id(t)] = path
    for m in ix.methods():
        ix.callers.setdefault(mkey(m), [])
        ix.callees.setdefault(mkey(m), [])
        for call in m.calls:
            targets, gap = _resolve(ix, m, call)
            for callee in targets:
                edge = Edge(m, callee, call.line, call)
                ix.edges.append(edge)
                ix.callers.setdefault(mkey(callee), []).append(edge)
                ix.callees[mkey(m)].append(edge)
            if gap:
                ix.call_gaps.setdefault(mkey(m), []).append((call, gap))
                ix.gaps.append(gap)
    ix.entry_points = [e for m in ix.methods() if (e := _entry_point(ix, m))]
    ix.gaps.extend(_import_gaps(ix))
    return ix


def _import_gaps(ix: CodeIndex) -> list[Gap]:
    """Plan task 4.5: every imported class the snapshot does not contain (framework classes excepted)."""
    out = []
    for path, fi in sorted(ix.files.items()):
        for m in re.finditer(r"(?:^|(?<=;))\s*import\s+(static\s+)?([\w.]+?)(\.\*)?\s*;", fi.text, re.M):
            full, wildcard = m.group(2), bool(m.group(3))
            if full.startswith(FRAMEWORK_PREFIXES):
                continue
            line = fi.text.count("\n", 0, m.start(2)) + 1
            if wildcard:
                out.append(Gap("WILDCARD_IMPORT", full + ".*", path, line,
                               f"wildcard import {full}.* cannot be checked class by class",
                               external=_external_pkg(ix, full + ".x")))
                continue
            cls = full.rsplit(".", 1)[-1] if not m.group(1) else full.rsplit(".", 2)[-2]
            if cls not in ix.types:
                out.append(Gap("MISSING_IMPORT", full, path, line, f"{full} is imported but is not in the snapshot",
                               external=_external_pkg(ix, full)))
    return out


def gap_summary(ix: CodeIndex) -> list[dict]:
    """One entry per missing symbol, with every place it is needed (for the UI and evidence package)."""
    grouped: dict[tuple, dict] = {}
    for g in ix.gaps:
        key = (g.kind if g.kind != "MISSING_IMPORT" else "MISSING_CLASS", g.symbol)
        item = grouped.setdefault(key, {"kind": key[0], "symbol": g.symbol, "external": g.external, "where": []})
        item["where"].append(f"{g.file}:{g.line}")
    for item in grouped.values():
        item["where"] = sorted(set(item["where"]))
    return sorted(grouped.values(), key=lambda i: (i["kind"], i["symbol"]))


# ---------------------------------------------------------------------- resolution


def _is_external(fi: FileIndex, type_name: str) -> bool:
    lang = BY_NAME.get(fi.language)
    builtins = lang.builtin_types if lang else JAVA_LANG
    prefixes = lang.external_prefixes if lang else FRAMEWORK_PREFIXES
    if type_name in builtins:
        return True
    imp = fi.import_for(type_name)
    if imp:
        return imp.startswith(prefixes) or imp.split(".")[0] in prefixes
    # wildcard framework imports (import java.util.*;)
    return any(i.endswith(".*") and i.startswith(prefixes) for i in fi.imports)


def _external_pkg(ix: CodeIndex, full: str) -> bool:
    roots = {".".join(fi.package.split(".")[:3]) for fi in ix.files.values() if fi.package}
    return not any(full.startswith(r + ".") for r in roots)


def _supertypes(ix: CodeIndex, t: TypeDecl) -> list[TypeDecl]:
    out, todo = [], list(t.extends)
    while todo:
        name = todo.pop()
        for st in ix.types.get(name, []):
            if st not in out:
                out.append(st)
                todo.extend(st.extends)
    return out


def _implementations(ix: CodeIndex, iface: str) -> list[TypeDecl]:
    return [t for ts in ix.types.values() for t in ts if iface in t.implements or iface in t.extends]


def _methods_named(ix: CodeIndex, types: list[TypeDecl], name: str) -> list[MethodDecl]:
    return [m for t in types for m in t.methods if m.name == name and not m.is_constructor]


def _field_type(ix: CodeIndex, t: TypeDecl, name: str) -> Optional[str]:
    for tt in [t, *_supertypes(ix, t)]:
        for f in tt.fields:
            if f.name == name:
                return _base_type(f.type)
    return None


def _resolve(ix: CodeIndex, m: MethodDecl, call: Call) -> tuple[list[MethodDecl], Optional[Gap]]:
    fi = ix.files[m.file]
    me = ix.type_of(m)
    q = call.qualifier
    if q == "<expr>":
        return [], None  # receiver is the result of another expression; its type is not tracked
    if q.startswith("this."):
        q = q[5:]
    if q in ("", "this"):
        found = _methods_named(ix, [me, *_supertypes(ix, me)], call.name)
        if found or me.extends:  # inherited from a framework superclass
            return found, None
        if call.name in {f.name for f in me.fields} or call.name in BUILTIN_METHODS:
            return [], None
        return [], Gap("METHOD_NOT_FOUND", f"{me.name}.{call.name}", m.file, call.line,
                       f"{me.name}.{call.name}() is called but not declared in the snapshot")
    head = q.split(".")[0]
    type_name = m.locals.get(head) or _field_type(ix, me, head)
    if type_name == LAMBDA_PARAM:
        return [], None  # untyped lambda parameter: not followed
    if type_name is None and head[:1].isupper():
        type_name = head  # static call on a class
    if type_name is None and "." in q and any(p[:1].isupper() for p in q.split(".")):
        type_name = _base_type(q)  # fully qualified static call, e.g. java.sql.Timestamp.from
    if type_name and "." in type_name:  # fully qualified type
        if type_name.startswith(FRAMEWORK_PREFIXES):
            return [], None
        cls = type_name.rsplit(".", 1)[-1]
        if cls in ix.types:
            return _resolve_on_type(ix, fi, m, call, cls)
        return [], Gap("MISSING_CLASS", type_name, m.file, call.line,
                       f"{type_name} is used ({cls}.{call.name}) but is not in the snapshot",
                       external=_external_pkg(ix, type_name))
    if type_name is None and fi.language != "java" and head in {i.split(".")[0] for i in fi.imports}:
        if _is_external(fi, head) or head in BY_NAME[fi.language].external_prefixes:
            return [], None  # call into an imported library module (e.g. sqlite3.connect)
    if type_name is None:
        return [], Gap("UNKNOWN_SYMBOL", q, m.file, call.line, f"cannot tell what {q!r} is in {m.qualified}")
    if "." in q:
        return [], None  # call on a field of the receiver (e.g. System.out, obj.field): not followed
    return _resolve_on_type(ix, fi, m, call, type_name)


def _resolve_on_type(ix: CodeIndex, fi: FileIndex, m: MethodDecl, call: Call, type_name: str):
    types = ix.types.get(type_name, [])
    if not types:
        if _is_external(fi, type_name):
            return [], None
        full = fi.import_for(type_name) or f"{fi.package}.{type_name}"
        return [], Gap("MISSING_CLASS", full, m.file, call.line,
                       f"{full} is used ({type_name}.{call.name}) but is not in the snapshot",
                       external=_external_pkg(ix, full))
    found = _methods_named(ix, types, call.name)
    targets: list[MethodDecl] = []
    for t in types:
        if t.kind == "interface":
            impls = _implementations(ix, t.name)
            if not impls:
                return [], Gap("NO_IMPLEMENTATION", t.name, m.file, call.line,
                               f"interface {t.name} has no implementation in the snapshot")
            targets += _methods_named(ix, impls, call.name)
    targets += [f for f in found if ix.type_of(f).kind != "interface"]
    if targets:
        return targets, None
    if call.name in BUILTIN_METHODS:
        return [], None
    for t in types:
        if t.kind == "record" and call.name in {f.name for f in t.fields}:
            return [], None  # record accessor
        if t.extends and not any(ix.types.get(e) for e in t.extends):
            return [], None  # inherited from an external superclass
    return [], Gap("METHOD_NOT_FOUND", f"{type_name}.{call.name}", m.file, call.line,
                   f"{type_name}.{call.name}() is called but not declared in the snapshot")


# ---------------------------------------------------------------------- entry points


def _route(*parts: str) -> str:
    joined = "/".join(p.strip("/") for p in parts if p and p.strip("/"))
    return "/" + joined


def _entry_point(ix: CodeIndex, m: MethodDecl) -> Optional[EntryPoint]:
    t = ix.type_of(m)
    if m.is_constructor:
        return None
    if t.annotation("RestController") or t.annotation("Controller"):
        for ann_name, verb in MAPPINGS.items():
            ann = m.annotation(ann_name)
            if ann:
                if verb is None:
                    mm = re.search(r"RequestMethod\.(\w+)", ann.args)
                    verb = mm.group(1) if mm else "ANY"
                base = t.annotation("RequestMapping")
                path = _route(base.values()[0] if base and base.values() else "",
                              ann.values()[0] if ann.values() else "")
                return EntryPoint(m, EntryPointKind.HTTP_ENDPOINT, f"{verb} {path}", path, verb)
    if m.name in ("doFilter", "doFilterInternal") and (set(t.extends) | set(t.implements)) & FILTER_BASES:
        return EntryPoint(m, EntryPointKind.FILTER, f"Filter {t.name}")
    if m.annotation("Scheduled"):
        return EntryPoint(m, EntryPointKind.SCHEDULED_JOB, f"Scheduled job {m.qualified}")
    if any(m.annotation(a) for a in LISTENERS):
        return EntryPoint(m, EntryPointKind.MESSAGE_LISTENER, f"Listener {m.qualified}")
    if m.name == "main" and len(m.params) == 1 and m.params[0].type in ("String[]", "String..."):
        return EntryPoint(m, EntryPointKind.MAIN, f"main() in {t.name}")
    if m.annotation("Bean") or m.annotation("PostConstruct") or (
            m.name == "run" and {"CommandLineRunner", "ApplicationRunner"} & set(t.implements)):
        return EntryPoint(m, EntryPointKind.OTHER, f"Framework startup: {m.qualified}")
    return None
