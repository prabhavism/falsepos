"""Java adapter: the original javalang + regex indexer (javaindex.py), unchanged."""

from __future__ import annotations

from proofpath import javaindex
from proofpath.javaindex import FileIndex

JAVA_LANG = frozenset({
    "String", "Object", "Integer", "Long", "Double", "Boolean", "Math", "System", "StringBuilder",
    "Character", "Byte", "Short", "Float", "Number", "Thread", "Class", "Enum", "Iterable", "Runnable",
    "Exception", "RuntimeException", "IllegalArgumentException", "IllegalStateException", "Record",
    "Throwable", "Error", "CharSequence", "Comparable", "StringBuffer", "Void", "Override",
    "int", "long", "double", "boolean", "char", "byte", "short", "float", "void", "var"})
FRAMEWORK_PREFIXES = ("java.", "javax.", "jakarta.", "org.springframework.", "org.slf4j.", "org.junit.",
                      "org.mockito.", "org.assertj.", "com.github.tomakehurst.wiremock.", "org.hamcrest.")


class JavaAdapter:
    name = "java"
    extensions = (".java",)
    builtin_types = JAVA_LANG
    external_prefixes = FRAMEWORK_PREFIXES

    def index_source(self, path: str, text: str) -> FileIndex:
        return javaindex.index_source(path, text)
