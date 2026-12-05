"""Language adapters: one interface between source files and the engine.

An adapter turns one source file into a `FileIndex` (types, methods, calls, annotations, fields), the
language-neutral model the call graph, route tracing, guard detection and rules work on. Framework
constructs are translated into the engine's vocabulary, which follows Spring names: an HTTP handler
carries a GetMapping / PostMapping / RequestMapping annotation on a type annotated RestController.

Adding a language = one module here with a class that implements `LanguageAdapter`, registered in
ADAPTERS. Files whose extension no adapter claims are not indexed (manifests and config are read
elsewhere, by artifacts.py).
"""

from __future__ import annotations

from typing import Optional, Protocol, runtime_checkable

from proofpath.javaindex import FileIndex


@runtime_checkable
class LanguageAdapter(Protocol):
    name: str  # stored on every FileIndex it produces (FileIndex.language)
    extensions: tuple[str, ...]  # e.g. (".java",)
    builtin_types: frozenset[str]  # type names that are part of the language, never "missing"
    external_prefixes: tuple[str, ...]  # import prefixes of framework / standard libraries, never "missing"

    def index_source(self, path: str, text: str) -> FileIndex: ...


def _adapters() -> list[LanguageAdapter]:
    from proofpath.languages.java import JavaAdapter
    from proofpath.languages.python import PythonAdapter
    return [JavaAdapter(), PythonAdapter()]


ADAPTERS: list[LanguageAdapter] = _adapters()
BY_NAME = {a.name: a for a in ADAPTERS}


def adapter_for(path: str) -> Optional[LanguageAdapter]:
    return next((a for a in ADAPTERS if path.endswith(a.extensions)), None)


def index_file(path: str, text: str) -> Optional[FileIndex]:
    """Index one source file with the adapter for its extension (None when no adapter claims it)."""
    a = adapter_for(path)
    if a is None:
        return None
    fi = a.index_source(path, text)
    fi.language = a.name
    return fi
