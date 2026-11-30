"""Function boundaries per language (DESIGN §6.1-3).

v0.1 implements Python with the standard-library `ast` module. Other
languages return no functions, so function-level matching falls back to
line-level matching for them (reported as `func_fallback`, DESIGN §6.4).
tree-sitter (MIT) is the planned parser for JS/TS, Java and Go.
"""

from __future__ import annotations

import ast
import warnings
from dataclasses import dataclass

LANG_BY_EXT = {
    ".py": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
}

FUNCTION_PARSERS = {"python"}


@dataclass(frozen=True)
class Func:
    name: str  # normalized qualified name, e.g. "Class.method"
    start: int
    end: int

    def contains(self, line: int) -> bool:
        return self.start <= line <= self.end


def language_of(path: str) -> str | None:
    dot = path.rfind(".")
    return LANG_BY_EXT.get(path[dot:].lower()) if dot >= 0 else None


def functions_for(path: str, text: str) -> list[Func] | None:
    """Return functions, or None when no parser exists or parsing fails."""
    if language_of(path) != "python":
        return None
    try:
        with warnings.catch_warnings():
            # target code is untrusted input; its invalid escapes etc. are not our warnings
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    out: list[Func] = []

    def visit(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                q = f"{prefix}{child.name}"
                start = min([child.lineno] + [d.lineno for d in child.decorator_list])
                out.append(Func(q, start, child.end_lineno or child.lineno))
                visit(child, q + ".")
            elif isinstance(child, ast.ClassDef):
                visit(child, f"{prefix}{child.name}.")
            else:
                visit(child, prefix)

    visit(tree, "")
    return sorted(out, key=lambda f: (f.start, f.end, f.name))


def innermost(funcs: list[Func], line: int) -> Func | None:
    best = None
    for f in funcs:
        if f.contains(line) and (best is None or (f.end - f.start) < (best.end - best.start)):
            best = f
    return best
