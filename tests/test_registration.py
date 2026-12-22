"""Load the repository's entry point the way Binary Ninja does: as a package with an arbitrary name."""

import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_COMMANDS = {
    "Syscall Resolver\\Scan Binary": "view",
    "Syscall Resolver\\Scan Current Function": "function",
    "Syscall Resolver\\Build SSN Table From This View": "view",
    "Syscall Resolver\\Load SSN Table From File...": "view",
    "Syscall Resolver\\Export SSN Database...": "view",
    "Syscall Resolver\\Show SSN Database": "view",
    "Syscall Resolver\\Remove SSN Table From Session...": "view",
    "Syscall Resolver\\Remove Syscall Resolver Annotations": "view",
}


def load_entry_point(name=None):
    name = name or f"installed_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


@pytest.fixture
def unload():
    names = []
    yield names
    for name in names:
        for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            del sys.modules[key]


def test_commands_registered_under_a_random_package_name(unload):
    name = load_entry_point()
    unload.append(name)
    registered = {c["name"]: c["kind"] for c in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert all(callable(c["action"]) and callable(c["is_valid"]) for c in bn.PluginCommand.registered)
    plugin = sys.modules[f"{name}.syscall_resolver.plugin"]
    assert sys.modules[f"{name}.syscall_resolver.bn_adapter"] is plugin.adapter
    assert f"{name}.syscall_resolver.core.stubs" in sys.modules  # relative imports resolved inside the package
    assert bn.Settings().contains("syscall_resolver.build")


def test_second_register_call_is_a_no_op(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.syscall_resolver.plugin"]
    before = list(bn.PluginCommand.registered)
    plugin.register()
    plugin.register()
    assert bn.PluginCommand.registered == before and len(before) == len(EXPECTED_COMMANDS)


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = load_entry_point()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.syscall_resolver.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    # Inside Binary Ninja a broken plugin module must show up in the log, not silently drop the commands.
    name = f"installed_{uuid.uuid4().hex}"
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.syscall_resolver.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        load_entry_point(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    # pytest (--import-mode=importlib) imports the repository's __init__.py as the top-level module
    # "__init__", which has no parent package, so the relative import cannot work there.
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_registered_actions_work_through_the_wrappers(unload):
    name = load_entry_point()
    unload.append(name)
    commands = {c["name"]: c for c in bn.PluginCommand.registered}
    show = commands["Syscall Resolver\\Show SSN Database"]
    bv = bn.BinaryView(b"\x90" * 16, start=0x1000)
    assert show["is_valid"](bv) is True and show["is_valid"](None) is False
    task = show["action"](bv)  # the work runs in a background task (synchronous in the fake)
    assert task.text.startswith("# SSN database") and bn.REPORTS
    scan = commands["Syscall Resolver\\Scan Current Function"]
    assert scan["is_valid"](None, None) is False
