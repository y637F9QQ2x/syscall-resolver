"""Static policy checks over the plugin sources (no execution of plugin code)."""

import ast
import io
import tokenize
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = next(p.parent for p in ROOT.glob("*/plugin.py"))
SOURCES = sorted(PACKAGE.rglob("*.py"))
CORE = [p for p in SOURCES if "core" in p.relative_to(PACKAGE).parts]
ENTRY = ROOT / "__init__.py"
LOCAL_NAMES = {PACKAGE.name} | {p.stem for p in SOURCES} | {"core"}
FORBIDDEN_MODULES = {"subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "xmlrpc",
                     "ctypes", "pickle", "marshal", "shelve", "requests", "multiprocessing", "webbrowser", "asyncio",
                     "tomllib"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
FORBIDDEN_ATTRIBUTE_CALLS = {("os", "system"), ("os", "popen"), ("os", "startfile"), ("os", "fork"),
                             ("os", "remove"), ("os", "unlink")}
FILE_IO_ATTRIBUTES = {"open", "read_text", "read_bytes", "write_text", "write_bytes", "mkdir", "touch", "unlink",
                      "rmdir", "iterdir", "glob", "rglob"}
#: Calls that delete files or directories.  The plugin never deletes anything (an interrupted export
#: leaves at most its uniquely named temporary file, see bn_adapter.write_file_atomic).
DELETING_ATTRIBUTE_CALLS = {"unlink", "rmdir", "rmtree", "removedirs"}
FORBIDDEN_TYPING = {"Self", "override", "TypeAliasType", "ReadOnly", "TypeIs"}
POST_310_NODES = {"TryStar", "TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple"}


def parse(path):
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 10))


def imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node, 0, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield node, node.level, node.module or ""


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_sources_parse_with_python_3_10_grammar(path):
    tree = parse(path)
    assert not [type(n).__name__ for n in ast.walk(tree) if type(n).__name__ in POST_310_NODES]


@pytest.mark.parametrize("path", [p for p in SOURCES if p.name != "__init__.py"], ids=lambda p: p.name)
def test_future_annotations(path):
    tree = parse(path)
    assert any(isinstance(n, ast.ImportFrom) and n.module == "__future__" and
               any(a.name == "annotations" for a in n.names) for n in tree.body)


@pytest.mark.parametrize("path", CORE, ids=lambda p: p.name)
def test_core_is_binary_ninja_free_and_stdlib_only(path):
    for _node, level, module in imports(parse(path)):
        top = module.split(".")[0]
        assert not top.startswith("binaryninja"), f"{path.name} imports {module}"
        if level == 0:
            assert top in {"__future__", "bisect", "collections", "contextlib", "dataclasses", "functools", "gzip",
                           "heapq", "io", "json", "re", "struct", "types", "typing", "zlib"}, module


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_package_internal_imports_are_relative(path):
    for _node, level, module in imports(parse(path)):
        if level == 0:
            assert module.split(".")[0] not in LOCAL_NAMES, f"{path.name}: absolute import of {module}"


def test_entry_point_shape():
    tree = parse(ENTRY)
    [try_node] = tree.body
    assert isinstance(try_node, ast.Try)
    [handler] = try_node.handlers
    assert isinstance(handler.type, ast.Name) and handler.type.id == "ImportError"
    first = try_node.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1 and first.module == f"{PACKAGE.name}.plugin"


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_no_dangerous_code(path):
    tree = parse(path)
    for _node, _level, module in imports(tree):
        assert module.split(".")[0] not in FORBIDDEN_MODULES, f"{path.name} imports {module}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in FORBIDDEN_CALLS, f"{path.name} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                assert (func.value.id, func.attr) not in FORBIDDEN_ATTRIBUTE_CALLS
                assert not (func.value.id == "os" and func.attr.startswith(("exec", "spawn")))
        if isinstance(node, ast.ImportFrom) and node.module == "typing":
            assert not {a.name for a in node.names} & FORBIDDEN_TYPING
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) != ("datetime", "UTC")
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}


@pytest.mark.parametrize("path", CORE, ids=lambda p: p.name)
def test_core_does_no_file_io(path):
    tree = parse(path)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            assert func.id != "open", f"{path.name}:{node.lineno} opens a file"
        elif isinstance(func, ast.Attribute):
            assert func.attr not in FILE_IO_ATTRIBUTES, f"{path.name}:{node.lineno} calls .{func.attr}()"


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_plugin_never_deletes_files(path):
    for node in ast.walk(parse(path)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr not in DELETING_ATTRIBUTE_CALLS, f"{path.name}:{node.lineno}"
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] + [getattr(node, "module", None) or ""]
            assert "shutil" not in names, f"{path.name}:{node.lineno} imports shutil"


@pytest.mark.parametrize("path", CORE, ids=lambda p: p.name)
def test_core_has_no_module_level_mutable_state(path):
    """Module-level names in the core are bound to immutable values (lookup tables are MappingProxyType)."""
    tree = parse(path)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        if names == ["__all__"]:
            continue
        assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), (
            f"{path.name}:{node.lineno} binds a mutable container at module level")
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            assert value.func.id not in {"list", "dict", "set", "bytearray", "defaultdict", "Counter", "deque"}, (
                f"{path.name}:{node.lineno}")
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Global), f"{path.name}:{node.lineno} uses global state"


def test_core_lookup_tables_are_read_only():
    from types import MappingProxyType

    from syscall_resolver.core import pe_exports, scanner, stubs

    for table in (stubs._ARCH_ALIASES, stubs._RANK, scanner.TABLE_ARCH_FOR_KIND, pe_exports._MACHINE_ARCH):
        assert isinstance(table, MappingProxyType)


def _quote(token_text):
    return token_text.lstrip("rRbBuUfF")[:1]


@pytest.mark.skipif(not hasattr(tokenize, "FSTRING_START"),
                    reason="Python < 3.12 already refuses to compile PEP 701 f-strings")
@pytest.mark.parametrize("path", SOURCES + sorted((ROOT / "tests").glob("*.py")) + [ENTRY], ids=lambda p: p.name)
def test_fstrings_are_python_3_10_compatible(path):
    """No PEP 701 f-strings: no reused quote character or backslash inside a replacement field."""
    problems = []
    quotes = []
    for token in tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline):
        if token.type == tokenize.FSTRING_START:
            if quotes and _quote(token.string) == quotes[-1]:
                problems.append((token.start, token.string))
            quotes.append(_quote(token.string))
        elif token.type == tokenize.FSTRING_END and quotes:
            quotes.pop()
        elif quotes and token.type == tokenize.STRING:
            if _quote(token.string) == quotes[-1] or "\\" in token.string:
                problems.append((token.start, token.string))
    assert not problems, problems


def test_no_data_files_are_shipped():
    """The plugin ships code only: no SSN table or other data extracted from third-party files.

    SSN tables are built at run time from DLLs the user provides, so nothing derived from Windows
    files is redistributed (see README "Limitations").
    """
    shipped = sorted(p.relative_to(PACKAGE).as_posix() for p in PACKAGE.rglob("*")
                     if p.is_file() and "__pycache__" not in p.parts)
    assert shipped and all(name.endswith(".py") for name in shipped), shipped
    assert not (PACKAGE / "data").exists()
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    limitations = readme.split("\n## Limitations\n", 1)[1].split("\n## ", 1)[0]
    assert "No SSN table is bundled" in limitations
