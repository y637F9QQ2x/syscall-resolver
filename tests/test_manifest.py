"""plugin.json must satisfy the Binary Ninja extension-repository rules."""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VALID_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
SERVER_VERSION_RE = re.compile(r"^v?(\d+)([.-](\d+))?([.-](\d+))?$")
MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _no_duplicates(pairs):
    keys = [k for k, _v in pairs]
    assert len(keys) == len(set(keys)), f"duplicate keys: {keys}"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    return json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] and set(manifest["type"]) <= VALID_TYPES and manifest["type"] == ["helper"]
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(isinstance(v, str) for v in manifest["installinstructions"].values())
    assert manifest["installinstructions"] == {
        platform: "Install via the Extension Manager (Plugins > Manage Extensions)." for platform in manifest["platforms"]}
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto" and len(manifest["author"]) <= 128


def test_longdescription(manifest):
    """Shown by the Extension Manager instead of the README (100+ characters), so it must stand alone."""
    long = manifest["longdescription"]
    assert 100 <= len(long) < 4000 and "## Features" in long and "## Usage" in long
    assert "Plugins > Syscall Resolver" in long and "Settings > Syscall Resolver" in long
    from syscall_resolver import plugin

    for _method, name, _description, _action, _check in plugin.COMMANDS:
        assert name in long, name
    assert "No table is bundled" in long and "Commands run in the background with Cancel" in long
    assert "](" not in long  # no links: a relative README link would break in the Extension Manager
    assert "not affiliated with or endorsed by" in long
    words = set(re.findall(r"[a-z]+", long.lower()))
    assert not words & {"first", "only", "best", "better", "faster", "fastest", "unique"}, words


def test_name_and_description(manifest):
    name = manifest["name"]
    assert name == "Windows Syscall Resolver" and 1 <= len(name) <= 64
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in name.lower()]
    assert manifest["description"] == "Resolve direct and indirect NT syscalls by build"
    assert 0 < len(manifest["description"]) <= 256 and "\n" not in manifest["description"]


def test_version(manifest):
    version = manifest["version"]
    assert VERSION_RE.match(version) and SERVER_VERSION_RE.match(version) and len(version) <= 16
    assert version == "1.0.6"
    from syscall_resolver import __version__

    assert __version__ == version


def test_license(manifest):
    license_file = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert license_file == MIT_TEXT
    raw = (ROOT / "LICENSE").read_bytes()  # read_text() would hide CRLF line endings
    assert b"\r" not in raw and raw.decode("utf-8") == MIT_TEXT
    assert manifest["license"] == {"name": "MIT", "text": MIT_TEXT}


def test_plugin_json_bytes():
    raw = (ROOT / "plugin.json").read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf") and b"\r" not in raw and raw.endswith(b"}\n")
    assert raw.startswith(b'{\n  "pluginmetadataversion": 2,\n')  # two-space indentation


def test_repository_files_exist():
    for name in ("README.md", "LICENSE", "plugin.json", "__init__.py", ".gitignore", "pyproject.toml",
                 ".gitattributes", ".github/workflows/ci.yml", ".github/workflows/release.yml"):
        assert (ROOT / name).is_file(), name
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage",
            "htmlcov/"} <= set(gitignore)
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'testpaths = ["tests"]' in pyproject and 'addopts = "--import-mode=importlib -q"' in pyproject


def test_pyproject_enforces_core_coverage():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert pyproject.splitlines()[0] == (
        "# Windows Syscall Resolver is a Binary Ninja plugin, not an installable Python distribution.")
    assert 'include = ["syscall_resolver/core/*"]' in pyproject and "fail_under = 90" in pyproject
    assert "branch = true" in pyproject


def test_ci_runs_the_full_matrix_with_coverage():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert "macos" not in ci.lower()  # macOS runners are scarce under release waves (suite rule)
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci and "fail-fast: false" in ci
    assert 'python -m pip install pytest "coverage[toml]"' in ci
    assert "python -m coverage run -m pytest tests/ -v" in ci and "python -m coverage report" in ci
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "Vector35/plugin_actions@v1" in release and "workflow_dispatch" in release


def _readme():
    return (ROOT / "README.md").read_text(encoding="utf-8")


def test_readme_documents_every_command_and_setting():
    readme = _readme()
    from syscall_resolver import plugin

    for _method, name, _description, _action, _check in plugin.COMMANDS:
        assert name in readme, name
    for key, properties in plugin.SETTINGS:
        assert f"`{key}`" in readme and properties["title"] in readme, key
    assert "## Installation" in readme and "Plugins > Manage Extensions" in readme
    assert readme.rstrip("\n").endswith("MIT, see [LICENSE](LICENSE).")


def test_readme_has_no_byline_and_no_tool_attribution():
    readme = _readme()
    assert "Kazuma " + "Matsumoto" not in readme  # the name belongs in LICENSE and plugin.json only
    lowered = readme.lower()
    for phrase in ("co-authored" + "-by", "generated " + "with", "anthro" + "pic", "clau" + "de"):
        assert phrase not in lowered, phrase


#: Directories and files that are never committed (see .gitignore) or are not text.
_NOT_SHIPPED = {".git", "__pycache__", ".pytest_cache", "htmlcov", ".coverage", "dist"}


def _shipped_text_files():
    for path in sorted(ROOT.rglob("*")):
        relative = path.relative_to(ROOT)
        if not path.is_file() or set(relative.parts) & _NOT_SHIPPED or relative.suffix in (".pyc", ".bndb"):
            continue
        yield relative, path.read_bytes().decode("utf-8")


def test_no_personal_or_machine_paths_in_any_shipped_file():
    drive = "C" + ":"
    patterns = [drive + "/Users", drive + "\\Users", drive + "/Tools", drive + "\\Tools",
                "/" + "home/", "/" + "Users/", "App" + "Data" + "/", "App" + "Data" + "\\"]
    checked = 0
    for relative, text in _shipped_text_files():
        checked += 1
        for pattern in patterns:
            assert pattern not in text, (relative.as_posix(), pattern)
    assert checked > 20


def test_readme_credits_prior_art_humbly():
    readme = _readme()
    prior_art = " ".join(readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0].split())
    for credit in ("Hell's Gate", "am0nsec", "Halo's Gate", "SEKTOR7", "Tartarus' Gate", "trickster0",
                   "SysWhispers2", "SysWhispers3", "@modexpblog", "FreshyCalls", "windows-syscalls", "j00ru",
                   "SyscallTables", "AtomicSyscall", "NtRays", "Volatility 3", "Syscaller", "h4z31"):
        assert credit in prior_art, credit
    for license_name in ("Apache License 2.0", "Mozilla Public License 2.0", "BSD 2-Clause License",
                         "BSD 3-Clause License", "Volatility Software License 1.0", "no license stated"):
        assert license_name in prior_art, license_name
    assert "No code from these projects is used; this implementation follows the public" in prior_art
    assert "not affiliated with or endorsed by" in prior_art and "grateful" in prior_art
    lowered = readme.lower()
    for claim in ("first plugin", "first tool", "first implementation", "the only ", "only plugin", "only tool",
                  "better than", "faster than", "superior", "state of the art"):
        assert claim not in lowered, claim
    assert "best" not in re.findall(r"[a-z]+", lowered)


def test_readme_license_section_lists_third_party_notices():
    readme = _readme()
    license_section = " ".join(readme.split("\n## License\n", 1)[1].split())
    assert "Vector35/sample_plugin" in license_section and "release.yml" in license_section
    assert "binaryninja-api" in license_section and license_section.count("(MIT License)") == 2
    assert "no files or data taken from Windows" in license_section
