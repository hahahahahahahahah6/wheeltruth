"""Tests for wheeltruth. Fake wheels/sdists are built in-test with zipfile/tarfile."""

import base64
import hashlib
import io
import os
import tarfile
import zipfile

import pytest

from wheeltruth import check as C
from wheeltruth.cli import main as cli_main


# ------------------------------------------------------------ fixtures


def _b64(data):
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def b(s):
    return s.encode("utf-8") if isinstance(s, str) else s


def dist_info_files(name="demo", version="0.1.0", entry_points=None):
    di = f"{name}-{version}.dist-info"
    files = {
        f"{di}/METADATA": b(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"),
        f"{di}/WHEEL": b(
            "Wheel-Version: 1.0\nGenerator: wheeltruth-tests\n"
            "Root-Is-Purelib: true\nTag: py3-none-any\n"
        ),
    }
    if entry_points:
        files[f"{di}/entry_points.txt"] = b(entry_points)
    return files


def record_text(files, dist_info):
    rows = []
    for f in sorted(files):
        data = files[f]
        rows.append(f"{f},sha256={_b64(data)},{len(data)}")
    rows.append(f"{dist_info}/RECORD,,")
    return ("\n".join(rows) + "\n").encode()


def write_wheel(path, files, name="demo", version="0.1.0",
                entry_points=None, include_record=True, record_text_override=None):
    """files: {arcname: bytes} for package content (dist-info added automatically)."""
    di = f"{name}-{version}.dist-info"
    all_files = dict(dist_info_files(name, version, entry_points))
    all_files.update({k: b(v) for k, v in files.items()})
    if include_record:
        all_files[f"{di}/RECORD"] = record_text_override or record_text(all_files, di)
    with zipfile.ZipFile(path, "w") as zf:
        for arc, content in all_files.items():
            zf.writestr(arc, content)
    return str(path)


def write_sdist(path, topdir, files):
    """files: {relpath: bytes} placed under topdir/."""
    with tarfile.open(path, "w:gz") as tf:
        for rel, content in files.items():
            data = b(content)
            ti = tarfile.TarInfo(f"{topdir}/{rel}")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return str(path)


def pkg_info_text(name="demo", version="0.1.0"):
    return b(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")


def codes(rep):
    return {(f.severity, f.code) for f in rep.findings}


# ------------------------------------------------------------------ wheel


def test_clean_wheel_no_findings(tmp_path):
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"x = 1\n",
        "demo/mod.py": b"y = 2\n",
    })
    (rep,) = C.check_artifacts([whl])
    assert rep.kind == "wheel"
    assert not rep.has_issues, [f.message for f in rep.findings]


def test_record_hash_mismatch(tmp_path):
    files = {"demo/__init__.py": b"x = 1\n"}
    di = "demo-0.1.0.dist-info"
    di_files = dist_info_files()
    di_files.update({k: b(v) for k, v in files.items()})
    rec = record_text(di_files, di)  # RECORD claims the ORIGINAL content
    tampered = dict(di_files)
    tampered["demo/__init__.py"] = b"TAMPERED\n"
    tampered[f"{di}/RECORD"] = rec
    whl = tmp_path / "demo-0.1.0-py3-none-any.whl"
    with zipfile.ZipFile(str(whl), "w") as zf:
        for arc, content in tampered.items():
            zf.writestr(arc, content)
    (rep,) = C.check_artifacts([str(whl)])
    assert ("error", "record-hash-mismatch") in codes(rep)


def test_record_size_mismatch(tmp_path):
    files = {"demo/__init__.py": b"x = 1\n"}  # 6 bytes
    di = "demo-0.1.0.dist-info"
    di_files = dist_info_files()
    di_files.update({k: b(v) for k, v in files.items()})
    lines = []
    for line in record_text(di_files, di).decode().splitlines():
        if line.startswith("demo/__init__.py,"):
            parts = line.split(",")
            parts[2] = "999"  # lie about the size
            line = ",".join(parts)
        lines.append(line)
    rec = ("\n".join(lines) + "\n").encode()
    payload = dict(di_files)
    payload[f"{di}/RECORD"] = rec
    whl = tmp_path / "demo-0.1.0-py3-none-any.whl"
    with zipfile.ZipFile(str(whl), "w") as zf:
        for arc, content in payload.items():
            zf.writestr(arc, content)
    (rep,) = C.check_artifacts([str(whl)])
    assert ("error", "record-size-mismatch") in codes(rep)


def test_file_missing_from_record(tmp_path):
    files = {"demo/__init__.py": b"x = 1\n"}
    di_files = dist_info_files()
    rec = record_text(di_files, "demo-0.1.0.dist-info")  # no package files listed
    whl = tmp_path / "demo-0.1.0-py3-none-any.whl"
    payload = dict(di_files)
    payload.update({k: b(v) for k, v in files.items()})
    payload["demo-0.1.0.dist-info/RECORD"] = rec
    with zipfile.ZipFile(str(whl), "w") as zf:
        for arc, content in payload.items():
            zf.writestr(arc, content)
    (rep,) = C.check_artifacts([str(whl)])
    assert ("error", "record-entry-missing") in codes(rep)


def test_record_lists_missing_file(tmp_path):
    files = {"demo/__init__.py": b"x = 1\n"}
    di = "demo-0.1.0.dist-info"
    di_files = dist_info_files()
    di_files.update({k: b(v) for k, v in files.items()})
    rows = [f"demo/ghost.py,sha256={_b64(b'x')},1"]
    for f in sorted(di_files):
        rows.append(f"{f},sha256={_b64(di_files[f])},{len(di_files[f])}")
    rows.append(f"{di}/RECORD,,")
    rec = ("\n".join(rows) + "\n").encode()
    whl = tmp_path / "demo-0.1.0-py3-none-any.whl"
    payload = dict(di_files)
    payload[f"{di}/RECORD"] = rec
    with zipfile.ZipFile(str(whl), "w") as zf:
        for arc, content in payload.items():
            zf.writestr(arc, content)
    (rep,) = C.check_artifacts([str(whl)])
    assert ("error", "record-dangling") in codes(rep)


def test_vendored_dist_info_record_is_not_merged(tmp_path):
    files = dist_info_files()
    files.update({
        "demo/__init__.py": b"",
        "demo/_vendor/dependency-2.0.dist-info/METADATA":
            b"Name: dependency\nVersion: 2.0\n",
        "demo/_vendor/dependency-2.0.dist-info/RECORD":
            b"dependency/__init__.py,,\n",
    })
    files["demo-0.1.0.dist-info/RECORD"] = record_text(
        files, "demo-0.1.0.dist-info"
    )
    whl = tmp_path / "demo-0.1.0-py3-none-any.whl"
    with zipfile.ZipFile(whl, "w") as zf:
        for arc, content in files.items():
            zf.writestr(arc, content)

    wheel = C.read_wheel(str(whl))
    (rep,) = C.check_artifacts([str(whl)])
    assert wheel.dist_info == "demo-0.1.0.dist-info"
    assert "dependency/__init__.py" not in wheel.record
    assert not [f for f in rep.findings if f.code == "record-dangling"]


def test_wheel_without_record(tmp_path):
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl",
                      {"demo/__init__.py": b"x=1\n"}, include_record=False)
    (rep,) = C.check_artifacts([whl])
    assert ("error", "record-missing") in codes(rep)


def test_entry_point_ok(tmp_path):
    ep = "[console_scripts]\ndemo-cli = demo.mod:main\n"
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
        "demo/mod.py": b"def main(): pass\n",
    }, entry_points=ep)
    (rep,) = C.check_artifacts([whl])
    assert not rep.has_issues


def test_entry_point_dangling(tmp_path):
    ep = "[console_scripts]\ndemo-cli = demo.missing:main\n[gui_scripts]\ndemo-gui = demo_missing:gone\n"
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl",
                      {"demo/__init__.py": b""}, entry_points=ep)
    (rep,) = C.check_artifacts([whl])
    dangling = [f for f in rep.findings if f.code == "entry-point-dangling"]
    assert len(dangling) == 2
    assert all(f.severity == "error" for f in dangling)


def test_entry_point_with_extras_marker(tmp_path):
    ep = "[console_scripts]\ndemo-cli = demo.mod:main [fancy]\n"
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
        "demo/mod.py": b"def main(): pass\n",
    }, entry_points=ep)
    (rep,) = C.check_artifacts([whl])
    assert not [f for f in rep.findings if f.code == "entry-point-dangling"]


def test_entry_point_can_target_shipped_data_file(tmp_path):
    ep = "[pkg_config]\nnumpy = numpy/_core/lib/pkgconfig/numpy.pc\n"
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "numpy/__init__.py": b"",
        "numpy/_core/lib/pkgconfig/numpy.pc": b"Name: NumPy\n",
    }, entry_points=ep)
    (rep,) = C.check_artifacts([whl])
    assert not [f for f in rep.findings if f.code == "entry-point-dangling"]


def test_entry_point_can_target_reexported_package_attribute(tmp_path):
    ep = "[fsspec.specs]\nhf = huggingface_hub.HfFileSystem\n"
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "huggingface_hub/__init__.py":
            b"from .hf_file_system import HfFileSystem\n",
        "huggingface_hub/hf_file_system.py": b"class HfFileSystem: pass\n",
    }, entry_points=ep)
    (rep,) = C.check_artifacts([whl])
    assert not [f for f in rep.findings if f.code == "entry-point-dangling"]


def test_inline_typed_python_does_not_require_sibling_stubs(tmp_path):
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
        "demo/py.typed": b"",
        "demo/a.py": b"x: int = 1\n",
        "demo/a.pyi": b"x: int\n",
        "demo/b.py": b"y: int = 2\n",
    })
    (rep,) = C.check_artifacts([whl])
    missing = [f for f in rep.findings if f.code == "typing-stub-missing"]
    assert not missing


def test_compiled_extension_without_source_or_stub_warns(tmp_path):
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
        "demo/py.typed": b"",
        "demo/native.cpython-312-x86_64-linux-gnu.so": b"binary",
    })
    (rep,) = C.check_artifacts([whl])
    missing = [f for f in rep.findings if f.code == "typing-stub-missing"]
    assert len(missing) == 1 and "demo/native" in missing[0].message
    assert missing[0].severity == "warning"


@pytest.mark.parametrize("stub_path, should_warn", [
    ("demo/native.pyi", False),
    ("demo/native/__init__.pyi", False),
    ("demo/native/child.pyi", True),
    ("demo/native_other/__init__.pyi", True),
])
def test_compiled_extension_package_stub_coverage(tmp_path, stub_path, should_warn):
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
        "demo/py.typed": b"",
        "demo/native.cpython-312-x86_64-linux-gnu.so": b"binary",
        stub_path: b"x: int\n",
    })
    (rep,) = C.check_artifacts([whl])
    missing = [f.detail for f in rep.findings if f.code == "typing-stub-missing"]
    assert missing == (["demo/native"] if should_warn else [])


def test_stub_orphan_is_info_only(tmp_path):
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
        "demo/c.pyi": b"x: int\n",
    })
    (rep,) = C.check_artifacts([whl])
    assert ("info", "typing-stub-orphan") in codes(rep)
    assert not rep.has_issues


def test_metadata_name_mismatch(tmp_path):
    di = dist_info_files(name="other", version="0.1.0")
    files = dict(di)
    files.update({"demo/__init__.py": b""})
    files["other-0.1.0.dist-info/RECORD"] = record_text(files, "other-0.1.0.dist-info")
    whl = tmp_path / "demo-0.1.0-py3-none-any.whl"
    with zipfile.ZipFile(str(whl), "w") as zf:
        for arc, content in files.items():
            zf.writestr(arc, content)
    (rep,) = C.check_artifacts([str(whl)])
    assert ("error", "metadata-name-mismatch") in codes(rep)


def test_metadata_version_mismatch_warning(tmp_path):
    di = dist_info_files(name="demo", version="0.2.0")
    files = dict(di)
    files.update({"demo/__init__.py": b""})
    files["demo-0.2.0.dist-info/RECORD"] = record_text(files, "demo-0.2.0.dist-info")
    whl = tmp_path / "demo-0.1.0-py3-none-any.whl"
    with zipfile.ZipFile(str(whl), "w") as zf:
        for arc, content in files.items():
            zf.writestr(arc, content)
    (rep,) = C.check_artifacts([str(whl)])
    assert ("warning", "metadata-version-mismatch") in codes(rep)


def test_empty_wheel_warns(tmp_path):
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl",
                      {"demo/data.json": b"{}"})
    (rep,) = C.check_artifacts([whl])
    assert ("warning", "wheel-no-python") in codes(rep)


def test_namespace_package_no_crash(tmp_path):
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
        "demo/sub/mod.py": b"z = 3\n",  # no demo/sub/__init__.py: namespace-ish
    })
    (rep,) = C.check_artifacts([whl])
    assert not [f for f in rep.findings if f.severity == "error"]


# ------------------------------------------------------------------ sdist


def test_sdist_clean(tmp_path):
    sdist = write_sdist(tmp_path / "demo-0.1.0.tar.gz", "demo-0.1.0", {
        "PKG-INFO": pkg_info_text(),
        "demo/__init__.py": b"",
        "demo/mod.py": b"",
    })
    (rep,) = C.check_artifacts([sdist])
    assert rep.kind == "sdist"
    assert not rep.has_issues


def test_sdist_no_pkg_info(tmp_path):
    sdist = write_sdist(tmp_path / "demo-0.1.0.tar.gz", "demo-0.1.0", {
        "demo/__init__.py": b"",
    })
    (rep,) = C.check_artifacts([sdist])
    assert ("error", "sdist-no-pkg-info") in codes(rep)


# ------------------------------------------------------- wheel vs sdist


def test_sdist_file_dropped_from_wheel(tmp_path):
    # The OpenSpace story: a tracked directory/file vanishes from the wheel.
    sdist = write_sdist(tmp_path / "demo-0.1.0.tar.gz", "demo-0.1.0", {
        "PKG-INFO": pkg_info_text(),
        "demo/__init__.py": b"",
        "demo/mod.py": b"",
        "demo/skills/helper.py": b"",
    })
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
        "demo/mod.py": b"",
    })
    _w, _s = C.check_artifacts([whl, sdist])
    missing = [f for f in _w.findings if f.code == "sdist-file-missing-in-wheel"]
    assert any("demo/skills/helper.py" in f.message for f in missing)
    assert all(f.severity == "warning" for f in missing)


def test_wheel_extra_file_is_info_only(tmp_path):
    sdist = write_sdist(tmp_path / "demo-0.1.0.tar.gz", "demo-0.1.0", {
        "PKG-INFO": pkg_info_text(),
        "demo/__init__.py": b"",
    })
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
        "demo/_generated.py": b"",
    })
    (wrep, _s) = C.check_artifacts([whl, sdist])
    assert ("info", "wheel-file-not-in-sdist") in codes(wrep)


def test_src_layout_no_false_positives(tmp_path):
    sdist = write_sdist(tmp_path / "demo-0.1.0.tar.gz", "demo-0.1.0", {
        "PKG-INFO": pkg_info_text(),
        "src/demo/__init__.py": b"",
        "src/demo/mod.py": b"",
    })
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
        "demo/mod.py": b"",
    })
    (wrep, _s) = C.check_artifacts([whl, sdist])
    assert not [f for f in wrep.findings if f.code == "sdist-file-missing-in-wheel"]


def test_sdist_tests_dir_ignored(tmp_path):
    sdist = write_sdist(tmp_path / "demo-0.1.0.tar.gz", "demo-0.1.0", {
        "PKG-INFO": pkg_info_text(),
        "demo/__init__.py": b"",
        "tests/test_demo.py": b"def test_x(): pass\n",
    })
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
    })
    (wrep, _s) = C.check_artifacts([whl, sdist])
    assert not [f for f in wrep.findings if f.code == "sdist-file-missing-in-wheel"]


def test_sdist_toplevel_module_dropped(tmp_path):
    sdist = write_sdist(tmp_path / "demo-0.1.0.tar.gz", "demo-0.1.0", {
        "PKG-INFO": pkg_info_text(),
        "demo/__init__.py": b"",
        "solo.py": b"a = 1\n",
    })
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
    })
    (wrep, _s) = C.check_artifacts([whl, sdist])
    assert any(f.code == "sdist-file-missing-in-wheel" and "solo.py" in f.message
               for f in wrep.findings)


# ---------------------------------------------------------------- project


def test_project_package_missing(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "pyproject.toml").write_text(
        '[project]\nname = "demo"\n[tool.setuptools]\npackages = ["demo", "ghost"]\n'
    )
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl",
                      {"demo/__init__.py": b""})
    (rep,) = C.check_artifacts([whl], project=str(proj))
    assert ("error", "project-package-missing") in codes(rep)


def test_project_autodiscovery_ok(tmp_path):
    proj = tmp_path / "proj"
    (proj / "demo").mkdir(parents=True)
    (proj / "demo" / "__init__.py").write_text("")
    (proj / "pyproject.toml").write_text('[project]\nname = "demo"\n')
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl",
                      {"demo/__init__.py": b""})
    (rep,) = C.check_artifacts([whl], project=str(proj))
    assert not [f for f in rep.findings if f.code == "project-package-missing"]


def test_project_setup_cfg_packages(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "setup.cfg").write_text(
        "[metadata]\nname = demo\n[options]\npackages =\n    demo\n"
    )
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl",
                      {"demo/__init__.py": b""})
    (rep,) = C.check_artifacts([whl], project=str(proj))
    assert not [f for f in rep.findings if f.code == "project-package-missing"]


# -------------------------------------------------------------------- CLI


def test_cli_exit_codes(tmp_path, capsys):
    good = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl",
                       {"demo/__init__.py": b""})
    assert cli_main(["check", good]) == 0
    bad = write_wheel(tmp_path / "bad-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
    }, name="bad", entry_points="[console_scripts]\nx = demo.nope:main\n")
    assert cli_main(["check", bad, "--quiet"]) == 1
    weird = tmp_path / "note.txt"
    weird.write_text("hello")
    assert cli_main(["check", str(weird), "--quiet"]) == 1


def test_cli_markdown_report(tmp_path, capsys):
    bad = write_wheel(tmp_path / "bad-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"",
    }, name="bad", entry_points="[console_scripts]\nx = demo.nope:main\n")
    rc = cli_main(["check", bad, "--report", "md"])
    out = capsys.readouterr().out
    assert rc == 1
    assert out.startswith("# wheeltruth report")
    assert "| error | `entry-point-dangling` |" in out


def test_cli_text_report_ok_message(tmp_path, capsys):
    good = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl",
                       {"demo/__init__.py": b""})
    assert cli_main(["check", good]) == 0
    assert "OK: no issues found" in capsys.readouterr().out


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as exc:
        cli_main(["--version"])
    assert exc.value.code == 0
    assert "0.3.0" in capsys.readouterr().out


# ------------------------------------------------------------------ smoke


def test_smoke_good_wheel(tmp_path):
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"VALUE = 42\n",
    })
    (rep,) = C.check_artifacts([whl], smoke=True)
    assert ("info", "smoke-ok") in codes(rep)
    assert not [f for f in rep.findings if f.severity == "error"]


def test_smoke_import_failure(tmp_path):
    whl = write_wheel(tmp_path / "demo-0.1.0-py3-none-any.whl", {
        "demo/__init__.py": b"import definitely_not_a_real_module_xyz\n",
    })
    (rep,) = C.check_artifacts([whl], smoke=True)
    assert ("error", "smoke-import-failed") in codes(rep)


# ------------------------------------------------------------------ misc


def test_parse_wheel_filename():
    assert C.parse_wheel_filename("demo-0.1.0-py3-none-any.whl") == ("demo", "0.1.0")
    assert C.parse_wheel_filename("my_pkg-1.2.3-1-py3-none-any.whl") == ("my_pkg", "1.2.3")
    assert C.parse_wheel_filename("nope.tar.gz") == (None, None)


def test_parse_sdist_filename():
    assert C.parse_sdist_filename("demo-0.1.0.tar.gz") == ("demo", "0.1.0")
    assert C.parse_sdist_filename("demo-0.1.0.tgz") == ("demo", "0.1.0")
    assert C.parse_sdist_filename("demo-0.1.0.zip") == ("demo", "0.1.0")


def test_unreadable_artifact(tmp_path):
    bad = tmp_path / "demo-0.1.0-py3-none-any.whl"
    bad.write_bytes(b"this is not a zip")
    (rep,) = C.check_artifacts([str(bad)])
    assert rep.findings and rep.findings[0].severity == "error"

# v0.3 regression coverage

def test_entry_point_attribute_and_namespace(tmp_path):
    ep = '[x]\na = demo.mod:missing\nb = demo.mod:Class.method\nc = ns:main\nd = ns.sub:main\ne = x\nf = demo.bad:whatever\ng = demo.mod:exported\n'
    whl = write_wheel(tmp_path / 'demo-0.1.0-py3-none-any.whl', {
        'demo/mod.py': '__all__ = ["exported"]\nclass Class: pass\n',
        'demo/bad.py': 'invalid syntax !!!', 'ns/sub.py': 'def main(): pass',
    }, entry_points=ep)
    rep, = C.check_artifacts([whl])
    assert sum(f.code == 'entry-point-attr-missing' for f in rep.findings) == 1
    assert sum(f.code == 'entry-point-dangling' for f in rep.findings) == 2
    ep = '[x]\nx =\n'
    whl = write_wheel(tmp_path / 'demo-0.1.0-py3-none-any.whl', {'demo.py': ''}, entry_points=ep)
    assert ('error', 'entry-point-empty') in codes(C.check_artifacts([whl])[0])

@pytest.mark.parametrize('module,path', [('_core', '_core.so'), ('demo._core', 'demo/_core.cpython-312-x86_64-linux-gnu.so'), ('demo._core', 'demo/_core.pyd'), ('demo._core', 'demo/_core.dylib')])
def test_entry_point_extension(tmp_path, module, path):
    whl = write_wheel(tmp_path / 'demo-0.1.0-py3-none-any.whl', {path: b'x'}, entry_points='[x]\na = %s:main\n' % module)
    assert not {f.code for f in C.check_artifacts([whl])[0].findings} & {'entry-point-dangling', 'entry-point-attr-missing'}

@pytest.mark.parametrize('a,b,equal', [('1.0','1.0.0',True), ('1.0rc1','1.0-rc1',True), ('1.0c1','1.0preview1',True), ('1.0','1.0.post1',False), ('1!1.0','1.0',False), ('v1.0-1','1.0.post1',True), ('1.0_dev1+ABC-1','1.0.dev1+abc.1',True), ('???','???',True)])
def test_version_equivalence(a,b,equal):
    assert C._versions_equal(a,b) == equal


def test_headers_and_dist_info(tmp_path):
    whl = write_wheel(tmp_path / 'demo-0.1.0-py3-none-any.whl', {'demo.py': '', 'demo-0.1.0.dist-info/METADATA': 'name: other\nNAME: demo\nversion: 0.1.0\n'})
    found = codes(C.check_artifacts([whl])[0])
    assert ('error', 'metadata-duplicate-field') in found
    assert ('warning', 'metadata-no-version-field') in found
    assert ('error', 'dist-info-mismatch') in found

@pytest.mark.parametrize('filename', ['bad.whl','demo-1-x-py3-none-any.whl','demo--py3-none-any.whl'])
def test_invalid_wheel_filename(tmp_path, filename):
    whl = write_wheel(tmp_path / filename, {'demo.py': ''})
    assert ('error', 'wheel-filename-invalid') in codes(C.check_artifacts([whl])[0])


def test_wheel_files_and_tags(tmp_path):
    path = tmp_path / 'demo-0.1.0-py3-none-any.whl'
    whl = write_wheel(path, {'demo.py': '', 'demo-0.1.0.dist-info/WHEEL': 'Tag: cp39-none-any\n'})
    assert ('warning','wheel-tag-mismatch') in codes(C.check_artifacts([whl])[0])
    whl = write_wheel(path, {'demo.py': '', 'demo-0.1.0.dist-info/WHEEL': 'Wheel-Version: 1.0\n'})
    assert ('warning','wheel-no-tag') in codes(C.check_artifacts([whl])[0])
    with zipfile.ZipFile(path, 'w') as z:
        z.writestr('demo-0.1.0.dist-info/RECORD', '')
    found = codes(C.check_artifacts([str(path)])[0])
    assert ('error','wheel-file-missing') in found and ('error','metadata-missing') in found
    assert ('error','metadata-no-name') not in found
    whl = write_wheel(tmp_path / 'demo-0.1.0-py3.py2-none-any.whl', {'demo.py': '', 'demo-0.1.0.dist-info/WHEEL': 'Tag: py3-none-any\nTag: py2-none-any\n'})
    assert ('warning','wheel-tag-mismatch') not in codes(C.check_artifacts([whl])[0])


def test_record_hardening(tmp_path):
    path = tmp_path / 'demo-0.1.0-py3-none-any.whl'
    di = 'demo-0.1.0.dist-info'
    rec = ('demo.py,nope,negative\ndemo.py,md5=bad,1\n../bad,sha256=,0\n%s/RECORD,sha256=abc,10\n' % di).encode()
    whl = write_wheel(path, {'demo.py': 'a', '../bad': 'x'}, record_text_override=rec)
    with zipfile.ZipFile(path, 'a') as z:
        z.writestr('demo.py', 'a')
    found = codes(C.check_artifacts([whl])[0])
    for code in ['wheel-duplicate-entry', 'record-duplicate-row', 'record-hash-malformed', 'wheel-unsafe-path']:
        assert ('error',code) in found
    assert ('warning','record-hash-weak') in found and ('warning','record-self-hash') in found
    assert ('error','record-hash-mismatch') in found
    whl = write_wheel(path, {'demo.py':'a'}, record_text_override=b'demo.py,unknown=x,-1\n')
    found = codes(C.check_artifacts([whl])[0])
    assert ('error','record-size-malformed') in found and ('error','record-hash-malformed') in found


def test_pairing_and_toplevel(tmp_path):
    whl = write_wheel(tmp_path / 'demo-1.0-py3-none-any.whl', {'demo.py': ''}, version='1.0')
    old = write_sdist(tmp_path / 'demo-2.0.tar.gz', 'demo-2.0', {'PKG-INFO':pkg_info_text(version='2.0'), 'missing.py':'', 'setup.py':''})
    match = write_sdist(tmp_path / 'demo-1.0.0.tar.gz', 'demo-1.0.0', {'PKG-INFO':pkg_info_text(version='1.0.0'), 'demo.py':'', 'setup.py':'', 'demo/__pycache__/a.pyc':'', 'demo.egg-info/a.py':''})
    rep = C.check_artifacts([whl, old, match])[0]
    assert not {f.code for f in rep.findings} & {'sdist-file-missing-in-wheel','wheel-sdist-version-mismatch'}
    assert ('warning','wheel-sdist-version-mismatch') in codes(C.check_artifacts([whl,old])[0])
    other = write_sdist(tmp_path / 'other-1.0.tar.gz', 'other-1.0', {'PKG-INFO':pkg_info_text('other','1.0'), 'missing.py':''})
    assert ('info','wheel-sdist-unpaired') in codes(C.check_artifacts([whl,other])[0])

@pytest.mark.parametrize('suffix,mode', [('.tar','w'),('.tar.bz2','w:bz2'),('.tar.xz','w:xz')])
def test_sdist_formats_and_unsafe(tmp_path,suffix,mode):
    path = tmp_path / ('demo-0.1.0'+suffix)
    with tarfile.open(path,mode) as tf:
        for name,data in [('demo-0.1.0/PKG-INFO',pkg_info_text()), ('../bad.py',b'')]:
            item=tarfile.TarInfo(name); item.size=len(data); tf.addfile(item,io.BytesIO(data))
    assert C.parse_sdist_filename(str(path)) == ('demo','0.1.0')
    assert ('error','sdist-unsafe-path') in codes(C.check_artifacts([str(path)])[0])


def test_pkg_info_exact_and_preferred(tmp_path):
    path=write_sdist(tmp_path/'demo-0.1.0.tar.gz','demo-0.1.0',{'fooPKG-INFO':pkg_info_text(), 'PKG-INFO':pkg_info_text(), 'demo.py':''})
    assert C.read_sdist(path).pkg_info['Name'] == ['demo']
    path=write_sdist(tmp_path/'demo-0.1.0.tar.gz','demo-0.1.0',{'fooPKG-INFO':pkg_info_text(), 'demo.py':''})
    assert ('error','sdist-no-pkg-info') in codes(C.check_artifacts([path])[0])

@pytest.mark.parametrize('config,expected', [
    ('[project]\nname="demo"\n[tool.setuptools]\npackages=[\n "demo.sub",\n]\npy-modules=["solo"]\n', ('demo',['demo','solo'])),
    ('[other]\nname="wrong"\n[tool.flit.module]\nname="flitmod"\n', (None,['flitmod'])),
    ('[tool.poetry]\nname="demo"\n[[tool.poetry.packages]]\ninclude="demo.sub"\n', ('demo',['demo'])),
    ('[tool.hatch.build.targets.wheel]\npackages=["src/demo"]\n', (None,['demo'])),
    ('[tool.setuptools.packages.find]\npackages=["wrong"]\n', (None,None)),
])
def test_project_toml_sections(tmp_path,config,expected):
    (tmp_path/'pyproject.toml').write_text(config)
    assert C.expected_packages_from_project(str(tmp_path)) == expected


def test_project_cfg_and_discovery(tmp_path):
    (tmp_path/'setup.cfg').write_text('[metadata]\nname = demo\n[options]\npackages =\n    demo.sub\n    other\npy_modules = solo, extra\n')
    assert C.expected_packages_from_project(str(tmp_path)) == ('demo',['demo','extra','other','solo'])
    (tmp_path/'setup.cfg').write_text('[options]\npackages = find:\n')
    for directory in ['src/ns','rootpkg','src/tests','src/.hidden']:
        (tmp_path/directory).mkdir(parents=True)
        (tmp_path/directory/'module.py').write_text('')
    (tmp_path/'rootpkg/__init__.py').write_text('')
    assert C.expected_packages_from_project(str(tmp_path))[1] == ['ns']


def test_cli_json_directory_and_missing(tmp_path,capsys):
    import json
    directory=tmp_path/'dist'; directory.mkdir()
    assert cli_main(['check',str(directory),'--report','json','--quiet']) == 1
    assert json.loads(capsys.readouterr().out)[0]['findings'][0]['code'] == 'no-artifacts'
    write_wheel(directory/'demo-0.1.0-py3-none-any.whl',{'demo.py':''})
    assert cli_main(['check',str(directory),'--report','json']) == 0
    assert len(json.loads(capsys.readouterr().out)) == 1
    assert cli_main(['check',str(tmp_path/'missing.whl'),'--quiet']) == 1


def test_smoke_modules_truncated_and_cleanup(tmp_path,monkeypatch):
    whl=write_wheel(tmp_path/'demo-0.1.0-py3-none-any.whl', {'ns/sub.py':'', '_native.cpython-312.so':'', **{'m%d.py'%i:'' for i in range(26)}})
    wheel=C.read_wheel(whl)
    assert 'ns' in C._top_level_modules(wheel) and '_native' in C._top_level_modules(wheel)
    temp=tmp_path/'smoke'; temp.mkdir()
    monkeypatch.setattr(C.tempfile,'mkdtemp',lambda **kw: str(temp))
    calls=[]
    def run(args, **kw):
        calls.append(kw)
        raise C.subprocess.TimeoutExpired(args, kw['timeout'])
    monkeypatch.setattr(C.subprocess,'run',run)
    rep=C.ArtifactReport(whl,'wheel'); C.smoke_test_wheel(wheel,rep,timeout=1)
    assert ('info','smoke-truncated') in codes(rep)
    assert calls[0]['cwd'] == str(temp) and calls[0]['timeout'] <= 1
    assert not temp.exists()
