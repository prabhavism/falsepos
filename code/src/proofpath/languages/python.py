"""Python adapter (small): classes, functions, calls and web-framework routes, from the standard `ast`.

Translations into the engine's vocabulary:
  * a module's top-level functions become methods of a type named after the module (kind "module");
  * Flask / FastAPI route decorators (`@app.get("/x")`, `@router.post(...)`, `@app.route("/x",
    methods=["POST"])`) become GetMapping / PostMapping / RequestMapping, and the module or class that
    holds them is marked RestController;
  * `self` is `this`; `self.repo = Repo()` or `repo: Repo` declares a field; `x = Repo()` or a parameter
    annotation `x: Repo` declares a local type; `Name(...)` with a capitalised name is a constructor call.
Limits: no type inference beyond those forms, no import of other modules' functions by name
(`from svc import run; run()` resolves only if `run` is a method of a class in the snapshot), and the
Java-specific guard and rule patterns (e.g. `throw new AccessDeniedException`) do not apply to Python.
"""

from __future__ import annotations

import ast
from pathlib import PurePosixPath
from typing import Optional

from proofpath.javaindex import Annotation, Call, FieldDecl, FileIndex, MethodDecl, Param, TypeDecl

VERBS = {"get": "GetMapping", "post": "PostMapping", "put": "PutMapping", "delete": "DeleteMapping",
         "patch": "PatchMapping", "route": "RequestMapping", "api_route": "RequestMapping"}
PY_BUILTINS = frozenset({"str", "int", "float", "bool", "bytes", "dict", "list", "set", "tuple", "object", "None",
                         "len", "print", "range", "open", "isinstance", "Exception", "ValueError", "PermissionError",
                         "Optional", "Any"})
PY_EXTERNAL = ("flask", "fastapi", "starlette", "django", "sqlalchemy", "os", "sys", "re", "json", "typing",
               "logging", "pathlib", "subprocess", "sqlite3", "requests")


def _dotted(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return "this" if node.id == "self" else node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def _type_name(node: Optional[ast.AST]) -> str:
    if node is None:
        return ""
    if isinstance(node, ast.Subscript):  # Optional[Repo], list[Repo]
        return _type_name(node.slice) if _dotted(node.value) in ("Optional",) else _dotted(node.value) or ""
    return (_dotted(node) or "").rsplit(".", 1)[-1]


def _route_annotation(dec: ast.AST) -> Optional[Annotation]:
    if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in VERBS):
        return None
    path = next((a.value for a in dec.args if isinstance(a, ast.Constant) and isinstance(a.value, str)), "")
    name = VERBS[dec.func.attr]
    methods = next((k.value for k in dec.keywords if k.arg == "methods"), None)
    if name == "RequestMapping" and isinstance(methods, (ast.List, ast.Tuple)) and len(methods.elts) == 1 \
            and isinstance(methods.elts[0], ast.Constant):
        name = VERBS.get(str(methods.elts[0].value).lower(), name)
    return Annotation(name, f'"{path}"', dec.lineno)


def _annotation(dec: ast.AST) -> Annotation:
    route = _route_annotation(dec)
    if route:
        return route
    target = dec.func if isinstance(dec, ast.Call) else dec
    return Annotation((_dotted(target) or "").rsplit(".", 1)[-1], "", dec.lineno)


class _Calls(ast.NodeVisitor):
    def __init__(self, m: MethodDecl):
        self.m = m

    def visit_Call(self, node: ast.Call) -> None:
        f = node.func
        if isinstance(f, ast.Name):
            if f.id[:1].isupper():
                self.m.news.append((f.id, node.lineno))
            else:
                self.m.calls.append(Call("", f.id, node.lineno))
        elif isinstance(f, ast.Attribute):
            q = _dotted(f.value)
            self.m.calls.append(Call(q if q else "<expr>", f.attr, node.lineno))
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Call):
            ty = _type_name(node.value.func)
            if ty[:1].isupper():
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self.m.locals.setdefault(t.id, ty)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name):
            self.m.locals.setdefault(node.target.id, _type_name(node.annotation))
        self.generic_visit(node)


class PythonAdapter:
    name = "python"
    extensions = (".py",)
    builtin_types = PY_BUILTINS
    external_prefixes = PY_EXTERNAL

    def index_source(self, path: str, text: str) -> FileIndex:
        tree = ast.parse(text)
        lines = text.splitlines(keepends=True)
        offsets = [0]
        for ln in lines:
            offsets.append(offsets[-1] + len(ln))
        module = PurePosixPath(path).stem
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imports += [f"{node.module}.{a.name}" for a in node.names]
            elif isinstance(node, ast.Import):
                imports += [a.name for a in node.names]

        def method(fn: ast.FunctionDef, owner: str, skip_self: bool) -> MethodDecl:
            start = min([d.lineno for d in fn.decorator_list] + [fn.lineno])
            args = fn.args.args[1:] if skip_self and fn.args.args else fn.args.args
            m = MethodDecl(name=fn.name, class_name=owner, params=[Param(_type_name(a.annotation) or "Object", a.arg)
                                                                   for a in args],
                           annotations=[_annotation(d) for d in fn.decorator_list], start_line=start,
                           decl_line=fn.lineno, end_line=fn.end_lineno or fn.lineno,
                           is_constructor=fn.name == "__init__", body="".join(lines[start - 1:fn.end_lineno]),
                           offset=offsets[start - 1], file=path)
            for p in m.params:
                if p.type != "Object":
                    m.locals[p.name] = p.type
            _Calls(m).visit(fn)
            return m

        types: list[TypeDecl] = []
        mod = TypeDecl(module, "module", [], [], [], 1, len(lines) or 1)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                mod.methods.append(method(node, module, skip_self=False))
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                ty = _type_name(node.annotation) if isinstance(node, ast.AnnAssign) else \
                    (_type_name(node.value.func) if isinstance(node.value, ast.Call) else "")
                for t in targets:
                    if isinstance(t, ast.Name):
                        mod.fields.append(FieldDecl(ty or "Object", t.id, node.lineno, [],
                                                    ast.get_source_segment(text, node.value) if node.value else None))
            elif isinstance(node, ast.ClassDef):
                t = TypeDecl(node.name, "class", [_annotation(d) for d in node.decorator_list],
                             [_type_name(b) for b in node.bases if _type_name(b)], [], node.lineno,
                             node.end_lineno or node.lineno)
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        m = method(item, node.name, skip_self=True)
                        t.methods.append(m)
                        if item.name == "__init__":  # self.repo = Repo() / self.repo: Repo
                            for st in ast.walk(item):
                                tgt = st.targets[0] if isinstance(st, ast.Assign) and len(st.targets) == 1 else \
                                    st.target if isinstance(st, ast.AnnAssign) else None
                                if isinstance(tgt, ast.Attribute) and _dotted(tgt.value) == "this":
                                    ty = _type_name(st.annotation) if isinstance(st, ast.AnnAssign) else (
                                        _type_name(st.value.func) if isinstance(st.value, ast.Call) else
                                        m.locals.get(st.value.id, "") if isinstance(st.value, ast.Name) else "")
                                    t.fields.append(FieldDecl(ty or "Object", tgt.attr, st.lineno))
                    elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                        t.fields.append(FieldDecl(_type_name(item.annotation), item.target.id, item.lineno))
                types.append(t)
        if mod.methods or mod.fields:
            types.insert(0, mod)
        for t in types:  # a module or class holding route handlers is a controller
            if any(a.name in ("GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping",
                              "RequestMapping") for m in t.methods for a in m.annotations):
                t.annotations.append(Annotation("RestController", "", t.start_line))
        package = ".".join(PurePosixPath(path).with_suffix("").parts)
        return FileIndex(path, package, imports, types, "python-ast", text)
