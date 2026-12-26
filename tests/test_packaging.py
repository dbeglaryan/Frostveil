"""The built package must contain the dashboard, and the version must be consistent."""
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent


def test_version_is_consistent():
    from modules import utils
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    declared = re.search(r'version = "([^"]+)"', pyproject).group(1)
    assert declared == utils.VERSION
    # No stale 2.0.0 strings in code that renders a version
    for name in ("modules/report.py", "modules/pdf_report.py", "modules/html_report.py",
                 "modules/opsec.py", "modules/export_formats.py"):
        assert '"2.0.0"' not in (ROOT / name).read_text(encoding="utf-8")


def test_gitignore_covers_every_output_format_and_keeps_fixtures():
    text = (ROOT / ".gitignore").read_text(encoding="utf-8")
    for pattern in ("*.jsonl", "*.sqlite", "*.db", ".env"):
        assert pattern in text, pattern
    assert "!tests/fixtures/**" in text


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """Both release files. The wheel is made from the source archive, so a leftover build/ folder cannot slip in."""
    # Only the dedicated "package" CI job installs build; skip here when it is absent.
    pytest.importorskip("build.__main__")  # a leftover build/ folder is not the build tool
    out = tmp_path_factory.mktemp("dist")
    done = subprocess.run([sys.executable, "-m", "build", "--no-isolation", "--outdir", str(out)],
                          cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert done.returncode == 0, done.stdout[-2000:]
    return next(out.glob("*.whl")), next(out.glob("*.tar.gz"))


@pytest.mark.slow
def test_built_wheel_contains_the_dashboard(built):
    with zipfile.ZipFile(built[0]) as z:
        names = z.namelist()
    assert any(n.endswith("ui/index.html") for n in names), "index.html missing from the wheel"
    assert any(n.endswith("ui/app.js") for n in names), "app.js missing from the wheel"
    assert any(n.endswith("ui/style.css") for n in names), "style.css missing from the wheel"
    import server
    for name, _ in server.UI_FILES.values():
        assert "ui/" + name in names, name + " missing from the wheel"
    for licence in ("ui/LUCIDE-LICENSE.txt", "ui/frost/fonts/OFL-Figtree.txt", "ui/frost/fonts/OFL-GeistMono.txt"):
        assert licence in names, licence + " missing from the wheel"
    assert not [n for n in names if n.endswith((".mjs", "tokens.json", "tailwind.css"))], "files only developers need"


@pytest.mark.slow
def test_source_archive_is_complete(built):
    with tarfile.open(str(built[1])) as archive:
        names = {name.split("/", 1)[-1] for name in archive.getnames()}
    for name in ("LICENSE", "CHANGELOG.md", "SECURITY.md", "main.py", "ui/index.html", "ui/frost/build.mjs", "ui/frost/tokens.json", ".gitignore",
                 "docs/images/overview-dark.png", "docs/images/logo-on-dark.svg", "tests/__init__.py", "tests/dashboard_check.js"):
        assert name in names, name + " missing from the source archive"
    assert not [n for n in names if n.endswith((".pyc", ".log")) or n.startswith("build/")]
