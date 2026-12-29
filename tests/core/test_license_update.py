"""Unit tests for core/license_update.py (Stage 6, PRO package updater).

These are the pure helpers extracted from license.py — signature verify,
safe tar extract, platform mapping.
"""

from __future__ import annotations

import tarfile
from pathlib import Path

import pytest

from pentool.core.license_update import (
    current_platform,
    safe_extract_tar,
    verify_pro_package_signature,
)


class TestVerifySignature:
    def test_garbage_returns_false(self):
        # Malformed signature / bytes must return False, never raise.
        assert verify_pro_package_signature(b"package-bytes", "not-a-b64-sig") is False

    def test_empty_archive_false(self):
        assert verify_pro_package_signature(b"", "") is False


class TestSafeExtractTar:
    def _make_tar(self, target: Path, member_name: str):
        src = target.parent / "content.txt"
        src.write_text("hello")
        arc = target.parent / "pkg.tar.gz"
        with tarfile.open(arc, "w:gz") as tar:
            tar.add(src, arcname=member_name)
        return arc

    def test_clean_extract(self, tmp_path):
        dest = tmp_path / "out"
        dest.mkdir()
        arc = self._make_tar(tmp_path / "x", "ok/file.txt")
        safe_extract_tar(arc, dest)
        assert (dest / "ok" / "file.txt").exists()

    def test_path_traversal_refused(self, tmp_path):
        dest = tmp_path / "out"
        dest.mkdir()
        arc = self._make_tar(tmp_path / "x", "../escape.txt")
        with pytest.raises(ValueError):
            safe_extract_tar(arc, dest)
        # nothing escaped
        assert not (tmp_path / "escape.txt").exists()

    def test_sibling_prefix_traversal_refused(self, tmp_path):
        # "out-evil" shares the "out" string prefix with dest — must still be refused.
        dest = tmp_path / "out"
        dest.mkdir()
        arc = self._make_tar(tmp_path / "x", "../out-evil/evil.txt")
        with pytest.raises(ValueError):
            safe_extract_tar(arc, dest)
        assert not (tmp_path / "out-evil" / "evil.txt").exists()

    def test_symlink_member_refused(self, tmp_path):
        dest = tmp_path / "out"
        dest.mkdir()
        arc = tmp_path / "pkg.tar.gz"
        with tarfile.open(arc, "w:gz") as tar:
            info = tarfile.TarInfo("link")
            info.type = tarfile.SYMTYPE
            info.linkname = str(tmp_path / "outside.txt")
            tar.addfile(info)
        with pytest.raises(ValueError):
            safe_extract_tar(arc, dest)
        assert not (dest / "link").exists()

    def test_hardlink_member_refused(self, tmp_path):
        dest = tmp_path / "out"
        dest.mkdir()
        arc = tmp_path / "pkg.tar.gz"
        with tarfile.open(arc, "w:gz") as tar:
            target = tarfile.TarInfo("target.txt")
            target.size = 0
            tar.addfile(target)
            info = tarfile.TarInfo("hardlink")
            info.type = tarfile.LNKTYPE
            info.linkname = "target.txt"
            tar.addfile(info)
        with pytest.raises(ValueError):
            safe_extract_tar(arc, dest)
        assert not (dest / "hardlink").exists()

    def test_fifo_member_refused(self, tmp_path):
        dest = tmp_path / "out"
        dest.mkdir()
        arc = tmp_path / "pkg.tar.gz"
        with tarfile.open(arc, "w:gz") as tar:
            info = tarfile.TarInfo("pipe")
            info.type = tarfile.FIFOTYPE
            tar.addfile(info)
        with pytest.raises(ValueError):
            safe_extract_tar(arc, dest)
        assert not (dest / "pipe").exists()

    @pytest.mark.parametrize("member_type", [tarfile.CHRTYPE, tarfile.BLKTYPE])
    def test_device_member_refused(self, tmp_path, member_type):
        dest = tmp_path / "out"
        dest.mkdir()
        arc = tmp_path / "pkg.tar.gz"
        with tarfile.open(arc, "w:gz") as tar:
            info = tarfile.TarInfo("device")
            info.type = member_type
            info.devmajor = 1
            info.devminor = 3
            tar.addfile(info)
        with pytest.raises(ValueError):
            safe_extract_tar(arc, dest)
        assert not (dest / "device").exists()

    def test_fallback_when_filter_kwarg_unsupported(self, tmp_path, monkeypatch):
        dest = tmp_path / "out"
        dest.mkdir()
        arc = self._make_tar(tmp_path / "x", "ok/file.txt")
        original_extractall = tarfile.TarFile.extractall
        calls = []

        def fake_extractall(self_tar, path, *args, **kwargs):
            calls.append(sorted(kwargs))
            if "filter" in kwargs:
                raise TypeError("extractall() got an unexpected keyword argument 'filter'")
            return original_extractall(self_tar, path, *args, **kwargs)

        monkeypatch.setattr(tarfile.TarFile, "extractall", fake_extractall)
        safe_extract_tar(arc, dest)
        assert calls == [["filter"], []]
        assert (dest / "ok" / "file.txt").exists()


class TestCurrentPlatform:
    @pytest.mark.parametrize(
        "sys,expected",
        [
            ("Linux", "linux"),
            ("Darwin", "macos"),
            ("Windows", "windows"),
            ("FreeBSD", "linux"),
        ],
    )
    def test_mapping(self, monkeypatch, sys, expected):
        monkeypatch.setattr("pentool.core.license_update.platform.system", lambda: sys)
        assert current_platform() == expected
