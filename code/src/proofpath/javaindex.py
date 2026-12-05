"""Plan task 4.2: Java indexer (classes, methods, fields, calls, imports, annotations).

The sample files do not compile, so we never need a full compiler:
- a structural scanner (comment/string aware brace matching) gives every type and member with its line span;
- calls and local variable types come from javalang when the file parses (Java 8 grammar),
  and from a regex fallback when it does not (records, switch arrows, text blocks).
Every result records which parser produced it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

try:  # pure-Python parser, MIT licence
    import javalang
except ImportError:  # pragma: no cover - pinned in requirements
    javalang = None

# --------------------------------------------------------------------------- data


@dataclass
class Annotation:
    name: str  # simple name, e.g. "GetMapping"
    args: str  # raw text inside the parentheses ("" if none)
    line: int

    def values(self, key: str = "value") -> list[str]:
        """String values of `key` (or the bare first argument for key='value')."""
        if not self.args:
            return []
        m = re.search(rf"\b{key}\s*=\s*(\{{[^}}]*\}}|\"(?:[^\"\\]|\\.)*\")", self.args)
        if m:
            chunk = m.group(1)
        elif key == "value" and not re.match(r"\s*\w+\s*=", self.args):
            chunk = self.args
        elif key == "value":
            m = re.search(r"\b(?:path)\s*=\s*(\{[^}]*\}|\"(?:[^\"\\]|\\.)*\")", self.args)
            chunk = m.group(1) if m else ""
        else:
            return []
        return re.findall(r"\"((?:[^\"\\]|\\.)*)\"", chunk)


@dataclass
class Param:
    type: str
    name: str
    annotations: list[Annotation] = field(default_factory=list)


@dataclass
class FieldDecl:
    type: str
    name: str
    line: int
    annotations: list[Annotation] = field(default_factory=list)
    initializer: Optional[str] = None  # raw text after '=' (original, strings kept)


@dataclass
class Call:
    qualifier: str  # "" (same class), "this", "repo", "this.repo", "SortColumns", or "<expr>" for a chained call
    name: str
    line: int
    is_method_ref: bool = False
    arguments: Optional[tuple[str, ...]] = None


@dataclass
class MethodDecl:
    name: str
    class_name: str
    params: list[Param]
    annotations: list[Annotation]
    start_line: int  # first annotation line
    decl_line: int
    end_line: int
    is_constructor: bool = False
    calls: list[Call] = field(default_factory=list)
    news: list[tuple[str, int]] = field(default_factory=list)  # (type, line) for `new Type(`
    locals: dict[str, str] = field(default_factory=dict)  # variable -> declared type
    body: str = ""  # original source of the whole member (annotations to closing brace)
    offset: int = field(default=0, repr=False)  # where `body` starts in the file
    file: str = ""

    @property
    def qualified(self) -> str:
        return f"{self.class_name}.{self.name}"

    def annotation(self, name: str) -> Optional[Annotation]:
        return next((a for a in self.annotations if a.name == name), None)


@dataclass
class TypeDecl:
    name: str
    kind: str  # class | interface | enum | record
    annotations: list[Annotation]
    extends: list[str]
    implements: list[str]
    start_line: int
    end_line: int
    fields: list[FieldDecl] = field(default_factory=list)
    methods: list[MethodDecl] = field(default_factory=list)

    def annotation(self, name: str) -> Optional[Annotation]:
        return next((a for a in self.annotations if a.name == name), None)


@dataclass
class FileIndex:
    path: str
    package: str
    imports: list[str]
    types: list[TypeDecl]
    parser: str  # "javalang" or "fallback" (Java), "python-ast" (Python)
    text: str
    language: str = "java"  # set by the language adapter that produced it (proofpath/languages)

    def import_for(self, simple: str) -> Optional[str]:
        return next((i for i in self.imports if i.rsplit(".", 1)[-1] == simple), None)


# --------------------------------------------------------------------------- lexical helpers

LAMBDA_PARAM = "<lambda>"  # lambda parameters have no declared type
_KEYWORDS = {"if", "for", "while", "switch", "catch", "synchronized", "return", "throw", "new", "super", "this",
             "else", "do", "try", "case", "assert", "yield"}
_MODIFIERS = re.compile(r"\b(public|private|protected|static|final|abstract|synchronized|native|transient|"
                        r"volatile|default|sealed|non-sealed|strictfp)\b")
_ANNOT = re.compile(r"@([\w.]+)")


def strip_code(text: str) -> str:
    """Blank out comments and the contents of string/char literals, keeping offsets and newlines."""
    out, i, n = list(text), 0, len(text)

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
        elif text.startswith('"""', i):
            j = text.find('"""', i + 3)
            j = n if j < 0 else j + 3
            blank(i + 3, j - 3)
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            blank(i + 1, min(j, n))
            i = j + 1
        else:
            i += 1
    return "".join(out)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _match_brace(s: str, open_idx: int) -> int:
    depth = 0
    for k in range(open_idx, len(s)):
        if s[k] == "{":
            depth += 1
        elif s[k] == "}":
            depth -= 1
            if depth == 0:
                return k
    return len(s) - 1


def _split_top(text: str, sep: str = ",") -> list[str]:
    parts, depth, cur = [], 0, []
    for ch in text:
        if ch in "<([{":
            depth += 1
        elif ch in ">)]}":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur))
    return parts


def _take_annotations(stripped: str, original: str, base: int, src: str) -> tuple[list[Annotation], int]:
    """Read leading annotations of a header. Returns them and the offset where the rest starts."""
    anns, i = [], 0
    while True:
        m = re.match(r"\s*@(?!interface\b)([\w.]+)\s*", stripped[i:])
        if not m:
            return anns, i
        name, j = m.group(1).rsplit(".", 1)[-1], i + m.end()
        args = ""
        if j < len(stripped) and stripped[j] == "(":
            depth, k = 0, j
            while k < len(stripped):
                depth += stripped[k] == "("
                depth -= stripped[k] == ")"
                if depth == 0:
                    break
                k += 1
            args = original[j + 1:k].strip()
            j = k + 1
        anns.append(Annotation(name, args, _line_of(src, base + i + len(m.group(0)) - len(m.group(0).lstrip()))))
        i = j


def _parse_params(stripped: str, original: str, base: int, src: str) -> list[Param]:
    params, offset = [], 0
    for raw in _split_top(stripped):
        start = stripped.index(raw, offset)
        offset = start + len(raw)
        anns, k = _take_annotations(raw, original[start:start + len(raw)], base + start, src)
        rest = _MODIFIERS.sub(" ", raw[k:]).strip()
        m = re.match(r"(.+?)\s*(?:\.\.\.)?\s+([\w$]+)$", rest, re.S)
        if m:
            params.append(Param(re.sub(r"\s+", "", m.group(1)), m.group(2), anns))
    return params


def _base_type(t: str) -> str:
    """'List<PayslipRow>' -> 'List', 'com.x.Foo[]' -> 'Foo', 'RestClient.Builder' -> 'RestClient' (outer class)."""
    t = re.sub(r"<.*>", "", t).replace("[]", "").replace("...", "").strip()
    parts = t.split(".")
    if len(parts) > 1 and parts[0][:1].islower():  # fully qualified: keep the package, drop nested names
        k = next((i for i, p in enumerate(parts) if p[:1].isupper()), len(parts) - 1)
        return ".".join(parts[:k + 1])
    return next((p for p in parts if p[:1].isupper()), parts[-1])


# --------------------------------------------------------------------------- structural scan

_TYPE_HEADER = re.compile(r"\b(class|interface|enum|record)\s+([\w$]+)")


def _scan_types(src: str, s: str, lo: int, hi: int, out: list[TypeDecl]) -> None:
    """Find type declarations in s[lo:hi] (depth 0 relative to lo) and parse their bodies."""
    seg_start, i, paren = lo, lo, 0
    while i < hi:
        ch = s[i]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren -= 1
        elif ch == ";" and paren == 0:
            seg_start = i + 1
        elif ch == "{" and paren == 0:
            end = _match_brace(s, i)
            header = s[seg_start:i]
            m = _TYPE_HEADER.search(header)
            if m:
                _parse_type(src, s, seg_start, i, end, m, out)
            i, seg_start = end, end + 1
        i += 1


def _parse_type(src: str, s: str, h0: int, brace: int, end: int, m: re.Match, out: list[TypeDecl]) -> None:
    header = s[h0:brace]
    anns, k = _take_annotations(header, src[h0:brace], h0, src)
    tail = header[m.end():]
    extends = re.findall(r"[\w$.]+", re.search(r"\bextends\s+([^{]*?)(?:\bimplements\b|$)", tail).group(1)) \
        if re.search(r"\bextends\b", tail) else []
    implements = re.findall(r"[\w$.]+", tail.split("implements", 1)[1]) if "implements" in tail else []
    extends = [_base_type(e) for e in extends if e not in ("extends",)]
    implements = [_base_type(e) for e in implements if not e[0].islower() or "." in e]
    t = TypeDecl(m.group(2), m.group(1), anns, extends, implements,
                 _line_of(src, h0 + k + (len(header[k:]) - len(header[k:].lstrip()))), _line_of(src, end))
    if t.kind == "record":
        comp = re.search(r"\(([^)]*)\)", tail, re.S)
        if comp:
            off = h0 + m.end() + comp.start(1)
            for p in _parse_params(comp.group(1), src[off:off + len(comp.group(1))], off, src):
                t.fields.append(FieldDecl(p.type, p.name, _line_of(src, off), p.annotations))
    out.append(t)
    _scan_members(src, s, brace + 1, end, t, out)


_METHOD = re.compile(r"(?:<[^>]*>\s*)?([\w$.<>\[\],?\s]+?)\s+([\w$]+)\s*\((.*)\)\s*(?:throws\s+[\w$.,\s]+)?$", re.S)
_CTOR = re.compile(r"(?:<[^>]*>\s*)?([\w$]+)\s*\((.*)\)\s*(?:throws\s+[\w$.,\s]+)?$", re.S)
_FIELD = re.compile(r"([\w$.<>\[\],?\s]+?)\s+([\w$]+)\s*(?:=(.*))?$", re.S)


def _scan_members(src: str, s: str, lo: int, hi: int, t: TypeDecl, out: list[TypeDecl]) -> None:
    seg_start, i, paren = lo, lo, 0
    if t.kind == "enum":  # skip the constant list
        semi = s.find(";", lo, hi)
        seg_start = i = (semi + 1) if semi >= 0 else hi
    while i < hi:
        ch = s[i]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren -= 1
        elif ch == "{" and paren == 0:
            header = s[seg_start:i]
            end = _match_brace(s, i)
            if "=" in _strip_ann_text(header) or "->" in header:  # initializer expression with a block
                i = end + 1
                continue
            if _TYPE_HEADER.search(_strip_ann_text(header)):
                _parse_type(src, s, seg_start, i, end, _TYPE_HEADER.search(header), out)
            else:
                _add_member(src, s, seg_start, i, end, t, block=True)
            i, seg_start = end + 1, end + 1
            continue
        elif ch == ";" and paren == 0:
            _add_member(src, s, seg_start, i, i, t, block=False)
            seg_start = i + 1
        i += 1


def _strip_ann_text(header: str) -> str:
    return re.sub(r"@[\w.]+\s*(\((?:[^()]|\([^()]*\))*\))?", " ", header)


def _add_member(src: str, s: str, h0: int, h1: int, end: int, t: TypeDecl, block: bool) -> None:
    header, original = s[h0:h1], src[h0:h1]
    if not header.strip():
        return
    anns, k = _take_annotations(header, original, h0, src)
    rest_off = h0 + k
    rest = _MODIFIERS.sub(lambda m: " " * len(m.group(0)), s[rest_off:h1])
    lead = len(rest) - len(rest.lstrip())
    decl_line = _line_of(src, rest_off + lead)
    start_line = anns[0].line if anns else decl_line
    if not rest.strip():
        return  # static/instance initializer block
    paren = rest.find("(")
    eq = rest.find("=")
    if paren >= 0 and (eq < 0 or paren < eq):
        m = _METHOD.match(rest.strip()) or None
        c = _CTOR.match(rest.strip())
        is_ctor = bool(c and c.group(1) == t.name and (not m or m.group(2) != t.name))
        name, ptxt = (c.group(1), c.group(2)) if is_ctor else ((m.group(2), m.group(3)) if m else (None, None))
        if name is None:
            return
        p_open = s.find("(", rest_off)
        p_close = _close_paren(s, p_open)
        params = _parse_params(s[p_open + 1:p_close], src[p_open + 1:p_close], p_open + 1, src)
        start_off = h0 + len(header) - len(header.lstrip())
        t.methods.append(MethodDecl(name, t.name, params, anns, start_line, decl_line, _line_of(src, end),
                                    is_ctor, body=src[start_off:end + 1], offset=start_off))
    elif not block:
        m = _FIELD.match(rest.strip())
        if m:
            init = None
            if m.group(3) is not None:
                eq_abs = s.find("=", rest_off)
                init = src[eq_abs + 1:h1].strip()
            t.fields.append(FieldDecl(re.sub(r"\s+", "", m.group(1)), m.group(2), decl_line, anns, init))


def _close_paren(s: str, open_idx: int) -> int:
    depth = 0
    for k in range(open_idx, len(s)):
        depth += s[k] == "("
        depth -= s[k] == ")"
        if depth == 0:
            return k
    return len(s) - 1


# --------------------------------------------------------------------------- calls: regex fallback

_CALL = re.compile(r"(?<![\w$@])([A-Za-z_$][\w$]*)\s*\(")
_MREF = re.compile(r"([\w$.]+)\s*::\s*([\w$]+)")
_NEW = re.compile(r"\bnew\s+([\w$.]+)\s*(?:<[^>]*>)?\s*[({]")
_LOCAL = re.compile(r"(?<![\w$.])([A-Z][\w$]*(?:\.[A-Z][\w$]*)*(?:<[^;=(){}]*?>)?(?:\[\])*)\s+([a-z_$][\w$]*)\s*(?==|;|:)")
_VAR = re.compile(r"\bvar\s+([a-z_$][\w$]*)\s*=\s*new\s+([\w$.]+)")
_LAMBDA = re.compile(r"(?:\(\s*([\w$\s,]*)\)|(?<![\w$.])([a-z_$][\w$]*))\s*->")
_INSTANCEOF = re.compile(r"\binstanceof\s+(?:final\s+)?([\w$.<>]+)\s+([a-z_$][\w$]*)")
_CATCH = re.compile(r"\bcatch\s*\(\s*(?:final\s+)?([\w$.|\s]+?)\s+([a-z_$][\w$]*)\s*\)")


def _qualifier(s: str, idx: int) -> str:
    j = idx - 1
    while j >= 0 and s[j] in " \t\n":
        j -= 1
    if j < 0 or s[j] != ".":
        return ""
    j -= 1
    while j >= 0 and s[j] in " \t\n":
        j -= 1
    if j >= 0 and s[j] in ")]":
        return "<expr>"
    end = j + 1
    while j >= 0 and (s[j].isalnum() or s[j] in "_$."):
        j -= 1
    qual = re.sub(r"\s+", "", s[j + 1:end])
    return qual if qual and not qual[0].isdigit() else "<expr>"


def _regex_calls(src: str, s: str, m: MethodDecl, body_off: int) -> None:
    body = s[body_off:body_off + len(m.body)]
    for mt in _CALL.finditer(body):
        name = mt.group(1)
        before = body[:mt.start()].rstrip()
        if name in _KEYWORDS or before.endswith("new") or re.search(r"\bnew\s+[\w$.]*$", before):
            continue
        if mt.start() == body.find(m.name + "(") and not before.endswith("."):  # the declaration itself
            if _line_of(src, body_off + mt.start()) == m.decl_line:
                continue
        opening = mt.end() - 1
        closing = _close_paren(body, opening)
        arguments = None
        if closing < len(body) and body[closing] == ")":
            start = opening + 1
            parts = []
            for segment in _split_top(body[start:closing]):
                parts.append(m.body[start:start + len(segment)].strip())
                start += len(segment) + 1
            arguments = tuple(parts)
        m.calls.append(Call(_qualifier(body, mt.start()), name, _line_of(src, body_off + mt.start()),
                            arguments=arguments))
    for mt in _MREF.finditer(body):
        m.calls.append(Call(mt.group(1), mt.group(2), _line_of(src, body_off + mt.start()), is_method_ref=True))
    # A line-based graph cannot distinguish repeated invocations on the same line.
    # Preserve an unknown binding if those invocations pass different arguments.
    calls = {}
    for call in m.calls:
        key = (call.line, call.name, call.qualifier, call.is_method_ref)
        if key in calls and calls[key].arguments != call.arguments:
            call.arguments = None
        calls[key] = call
    m.calls = sorted(calls.values(), key=lambda c: (c.line, c.name, c.qualifier))
    for mt in _LOCAL.finditer(body):
        m.locals.setdefault(mt.group(2), _base_type(mt.group(1)))
    for mt in _VAR.finditer(body):
        m.locals.setdefault(mt.group(1), _base_type(mt.group(2)))
    for mt in _INSTANCEOF.finditer(body):
        m.locals.setdefault(mt.group(2), _base_type(mt.group(1)))
    for mt in _LAMBDA.finditer(body):
        for name in re.findall(r"[\w$]+", mt.group(1) or mt.group(2) or ""):
            m.locals.setdefault(name, LAMBDA_PARAM)
    for mt in _CATCH.finditer(body):
        m.locals.setdefault(mt.group(2), _base_type(mt.group(1).split("|")[0]))


def _news(src: str, s: str, m: MethodDecl, body_off: int) -> None:
    body = s[body_off:body_off + len(m.body)]
    m.news = [(_base_type(mt.group(1)), _line_of(src, body_off + mt.start())) for mt in _NEW.finditer(body)]


# --------------------------------------------------------------------------- calls: javalang


def _name_line(m: MethodDecl, name: str, near: int) -> int:
    """javalang reports the receiver's line; move to the first line at or after it that has `name(`."""
    lines = m.body.splitlines()
    for k in range(max(near - m.start_line, 0), len(lines)):
        if re.search(rf"\b{re.escape(name)}\s*\(", lines[k]):
            return m.start_line + k
    return near


def _find_line(m: MethodDecl, pattern: str) -> int:
    """Line of the first match of `pattern` in the member's source (javalang omits some positions)."""
    hit = re.search(pattern, m.body)
    return m.start_line + m.body.count("\n", 0, hit.start()) if hit else m.decl_line


def _javalang_calls(tree, types: list[TypeDecl]) -> None:
    by_line = {(m.class_name, m.decl_line): m for t in types for m in t.methods}
    by_name = {}
    for t in types:
        for m in t.methods:
            by_name.setdefault((m.class_name, m.name), []).append(m)
    for _, cls in tree.filter(javalang.tree.TypeDeclaration):
        for member in list(cls.methods) + list(getattr(cls, "constructors", []) or []):
            line = member.position.line if member.position else None
            cands = by_name.get((cls.name, member.name), [])
            target = by_line.get((cls.name, line)) or next(
                (c for c in cands if line and c.start_line <= line <= c.end_line), None) or (cands[0] if len(cands) == 1 else None)
            if target is None:
                continue
            lexical_calls = {(c.line, c.name, c.qualifier, c.is_method_ref): c.arguments for c in target.calls}
            target.calls = []  # locals from the regex pass are kept: they also cover lambdas and patterns
            for _, node in member.filter(javalang.tree.MethodInvocation):
                q = node.qualifier
                pos = _name_line(target, node.member, node.position.line if node.position else target.decl_line)
                qual = "<expr>" if q is None else q
                target.calls.append(Call(qual, node.member, pos))  # chained selectors are visited by filter()
            for _, node in member.filter(javalang.tree.This):
                sels = node.selectors or []
                for a, b in zip(sels, sels[1:]):
                    if isinstance(a, javalang.tree.MemberReference) and isinstance(b, javalang.tree.MethodInvocation):
                        line_b = b.position.line if b.position else target.decl_line
                        target.calls.append(Call(f"this.{a.member}", b.member, line_b))
                if sels and isinstance(sels[0], javalang.tree.MethodInvocation):
                    line_s = sels[0].position.line if sels[0].position else target.decl_line
                    target.calls.append(Call("this", sels[0].member, line_s))
            for _, node in member.filter(javalang.tree.MethodReference):
                exp = node.expression
                qual = "this" if isinstance(exp, javalang.tree.This) else (
                    getattr(exp, "member", None) or getattr(exp, "name", None) or "<expr>")
                if getattr(exp, "qualifier", None):
                    qual = f"{exp.qualifier}.{qual}"
                line_r = node.position.line if getattr(node, "position", None) else _find_line(
                    target, rf"::\s*{re.escape(node.method.member)}\b")
                target.calls.append(Call(qual, node.method.member, line_r, is_method_ref=True))
            for _, node in member.filter(javalang.tree.LocalVariableDeclaration):
                for d in node.declarators:
                    target.locals[d.name] = _base_type(node.type.name)
            for _, node in member.filter(javalang.tree.TryResource):
                target.locals[node.name] = _base_type(node.type.name)
            for _, node in member.filter(javalang.tree.EnhancedForControl):
                for d in node.var.declarators:
                    target.locals.setdefault(d.name, node.var.type.name.rsplit(".", 1)[-1])
            for _, node in member.filter(javalang.tree.CatchClauseParameter):
                target.locals.setdefault(node.name, node.types[0].rsplit(".", 1)[-1])
            for call in target.calls:
                call.arguments = lexical_calls.get((call.line, call.name, call.qualifier, call.is_method_ref))
            known = {(c.name, c.line) for c in target.calls if c.qualifier != "<expr>"}
            target.calls = sorted({(c.line, c.name, c.qualifier, c.is_method_ref): c for c in target.calls
                                   if not (c.qualifier == "<expr>" and (c.name, c.line) in known)}.values(),
                                  key=lambda c: (c.line, c.name, c.qualifier))


# --------------------------------------------------------------------------- entry


def index_source(path: str, text: str) -> FileIndex:
    s = strip_code(text)
    pkg = re.search(r"^\s*package\s+([\w.]+)\s*;", s, re.M)
    package = pkg.group(1) if pkg else ""
    imports = [m.group(1) for m in re.finditer(r"(?:^|(?<=;))\s*import\s+(?:static\s+)?([\w.*]+)\s*;", s, re.M)]
    types: list[TypeDecl] = []
    _scan_types(text, s, 0, len(s), types)
    for t in types:
        for m in t.methods:
            _regex_calls(text, s, m, m.offset)
            _news(text, s, m, m.offset)
    parser = "fallback"
    if javalang is not None:
        try:
            tree = javalang.parse.parse(text)
        except Exception:  # javalang only knows Java 8; anything newer uses the fallback
            tree = None
        if tree is not None:
            _javalang_calls(tree, types)
            parser = "javalang"
    for t in types:
        for m in t.methods:
            m.file = path
            for p in m.params:
                m.locals.setdefault(p.name, _base_type(p.type))
    return FileIndex(path, package, imports, types, parser, text)
