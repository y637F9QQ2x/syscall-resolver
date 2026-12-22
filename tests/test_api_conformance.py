"""Keep the fake Binary Ninja API honest: compare it with the real Python API sources.

The real sources are only parsed (``ast``), never imported, so no Binary Ninja
core or license is needed.  The test is skipped when no installation is found;
set ``BN_PYTHON_API`` to the directory that contains ``binaryninja/`` to point
it at a specific installation.
"""

import ast
import functools
import inspect
import os
from pathlib import Path

import binaryninja as fake
import pytest


def _candidates():
    if os.environ.get("BN_PYTHON_API"):
        yield Path(os.environ["BN_PYTHON_API"])
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield Path(local) / "Programs" / "Vector35" / "BinaryNinja" / "python"
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(env):
            yield Path(os.environ[env]) / "Vector35" / "BinaryNinja" / "python"
    yield Path("/Applications/Binary Ninja.app/Contents/Resources/python")
    yield Path.home() / "binaryninja" / "python"
    yield Path("/opt/binaryninja/python")


API = next((p / "binaryninja" for p in _candidates() if (p / "binaryninja" / "binaryview.py").is_file()), None)
pytestmark = pytest.mark.skipif(API is None, reason="no Binary Ninja Python API sources found")

MODULE_FUNCTIONS = {
    "log.py": ["log_debug", "log_info", "log_warn", "log_error", "log_alert"],
    "interaction.py": ["get_open_filename_input", "get_save_filename_input", "get_text_line_input",
                       "get_choice_input", "show_message_box", "show_markdown_report", "show_plain_text_report"],
    "__init__.py": ["core_ui_enabled", "user_directory"],
}
CLASS_METHODS = {
    ("plugin.py", "PluginCommand"): ["register", "register_for_address", "register_for_range",
                                     "register_for_function"],
    ("settings.py", "Settings"): ["register_group", "register_setting", "contains", "keys", "get_bool",
                                  "get_double", "get_integer", "get_string", "get_string_list", "set_bool",
                                  "set_double", "set_integer", "set_string", "set_string_list"],
    ("plugin.py", "BackgroundTask"): ["__init__", "finish", "cancel"],
    ("plugin.py", "BackgroundTaskThread"): ["__init__", "run", "start", "join"],
    ("binaryview.py", "BinaryView"): ["read", "get_comment_at", "set_comment_at", "get_tag_type", "create_tag_type",
                                      "add_tag", "get_tags_at", "get_function_at", "get_functions_containing",
                                      "define_user_symbol", "get_symbols_by_name", "undoable_transaction",
                                      "begin_undo_actions", "commit_undo_actions", "get_type_library",
                                      "add_type_library", "import_library_object", "show_markdown_report",
                                      "show_plain_text_report", "get_tags", "remove_user_data_tag"],
    ("function.py", "Function"): ["get_comment_at", "set_comment_at", "set_user_type",
                                  "get_instruction_containing_address", "get_tags_at", "add_tag",
                                  "remove_user_address_tag"],
    ("platform.py", "Platform"): ["get_type_libraries_by_name"],
    ("typelibrary.py", "TypeLibrary"): ["get_named_object"],
    ("types.py", "Symbol"): ["__init__"],
}
CLASS_ATTRIBUTES = {
    ("binaryview.py", "BinaryView"): ["start", "end", "length", "arch", "platform", "view_type", "file", "parent_view",
                                      "segments", "type_libraries", "functions", "address_comments"],
    ("binaryview.py", "Segment"): ["start", "end", "length", "executable", "readable", "writable"],
    ("binaryview.py", "Tag"): ["type", "data"],
    ("binaryview.py", "TagType"): ["name", "icon"],
    ("function.py", "Function"): ["start", "name", "symbol", "arch", "view", "address_ranges", "has_user_type",
                                  "comments", "tags"],
    ("types.py", "CoreSymbol"): ["name", "address", "auto", "type"],
    ("plugin.py", "BackgroundTask"): ["progress", "cancelled", "finished", "can_cancel"],
}
ENUMS = ["MessageBoxButtonSet", "MessageBoxIcon", "SegmentFlag", "SettingsScope", "SymbolType"]


@functools.lru_cache(maxsize=None)
def _tree(name):
    return ast.parse((API / name).read_text(encoding="utf-8"))


def _real_params(node):
    args = node.args
    names = [a.arg for a in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names + [a.arg for a in args.kwonlyargs]


def _fake_params(func):
    params = list(inspect.signature(func).parameters.values())
    return [p.name for p in params if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]


def _class(tree, name):
    return next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name)


@pytest.mark.parametrize("module, name", [(m, n) for m, names in MODULE_FUNCTIONS.items() for n in names])
def test_module_functions(module, name):
    real = next(n for n in _tree(module).body if isinstance(n, ast.FunctionDef) and n.name == name)
    assert _fake_params(getattr(fake, name)) == _real_params(real)


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_METHODS.items() for n in names])
def test_class_methods(module, cls, name):
    real = next(n for n in _class(_tree(module), cls).body if isinstance(n, ast.FunctionDef) and n.name == name)
    fake_cls = getattr(fake, cls)
    method = inspect.getattr_static(fake_cls, name)
    if isinstance(method, (classmethod, staticmethod)):
        method = method.__func__
    params = _fake_params(method)
    if params and params[0] in ("self", "cls"):
        params = params[1:]
    assert params == _real_params(real)


@pytest.mark.parametrize("module, cls, name",
                         [(m, c, n) for (m, c), names in CLASS_ATTRIBUTES.items() for n in names])
def test_attributes_used_by_the_plugin_exist(module, cls, name):
    real = _class(_tree(module), cls)
    defined = {n.name for n in real.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    assert name in defined, f"{cls}.{name} is not defined by the real API"


@pytest.mark.parametrize("name", ENUMS)
def test_enum_values(name):
    real = _class(_tree("enums.py"), name)
    values = {t.targets[0].id: ast.literal_eval(t.value) for t in real.body
              if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name)}
    assert {m.name: int(m.value) for m in getattr(fake, name)}.items() <= values.items()


def _star_exports(module):
    """Names ``from .<module> import *`` binds: ``__all__`` when defined, else public top-level defs."""
    tree = _tree(f"{module}.py")
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "__all__" for t in node.targets):
            return set(ast.literal_eval(node.value))
    return {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and not n.name.startswith("_")}


def _exported_names():
    """Names reachable as ``binaryninja.<name>`` (classes/functions defined by the API package itself)."""
    names = set()
    for node in _tree("__init__.py").body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 1 and (API / f"{node.module}.py").is_file():
            if any(alias.name == "*" for alias in node.names):
                names |= _star_exports(node.module)
            else:
                names.update(alias.asname or alias.name for alias in node.names)
    return names


def test_every_binaryninja_attribute_the_plugin_uses_is_exported():
    package = Path(__file__).resolve().parent.parent / "syscall_resolver"
    used = set()
    for source in (package / "bn_adapter.py", package / "plugin.py"):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "bn":
                used.add(node.attr)
    assert used >= {"PluginCommand", "Settings", "BackgroundTaskThread", "log_info", "show_message_box"}
    assert used <= _exported_names()
    assert used <= set(dir(fake))
