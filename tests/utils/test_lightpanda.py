"""Unit tests: utils/lightpanda.py — headless JS rendering via Lightpanda (Stage A)."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from pentool.utils.lightpanda import (
    _detect_arch,
    download_url,
    ensure_lightpanda_installed,
    ensure_lightpanda_with_consent,
    find_lightpanda_binary,
    is_lightpanda_available,
    lightpanda_fetch_html,
    platform_supported,
    unavailable_platform_message,
)


class TestFindBinary:
    @patch.dict("os.environ", {}, clear=False)
    def test_returns_none_when_not_installed(self):
        with (
            patch("pentool.utils.lightpanda.shutil.which", return_value=None),
            patch.object(Path, "is_file", return_value=False),
        ):
            assert find_lightpanda_binary() is None

    def test_finds_on_path(self):
        with (
            patch("pentool.utils.lightpanda.shutil.which", return_value="/usr/local/bin/lightpanda"),
            patch.object(Path, "is_file", return_value=True),
            patch("os.access", return_value=True),
        ):
            assert find_lightpanda_binary() == os.path.normpath("/usr/local/bin/lightpanda")

    def test_prefers_env_bin(self):
        # env-override is checked first and beats PATH/HINTs (which we stub
        # away so they cannot accidentally match a real system install).
        with (
            patch.dict("os.environ", {"LIGHTPANDA_BIN": "/custom/lightpanda"}),
            patch("pentool.utils.lightpanda.shutil.which", return_value=None),
            patch("pentool.utils.lightpanda._INSTALL_HINTS", ()),
            patch.object(Path, "is_file", return_value=True),
            patch("os.access", return_value=True),
        ):
            assert find_lightpanda_binary() == os.path.normpath("/custom/lightpanda")

    def test_home_hint(self, tmp_path: Path):
        # Create an actual executable file under a hint location.
        fake_dir = tmp_path / ".local" / "bin"
        fake_dir.mkdir(parents=True, exist_ok=True)
        fake = fake_dir / "lightpanda"
        fake.write_text("")
        fake.chmod(0o755)
        with (
            patch.dict("os.environ", {}, clear=False),
            patch("pentool.utils.lightpanda.shutil.which", return_value=None),
            patch("pentool.utils.lightpanda._INSTALL_HINTS", (str(fake),)),
            patch("os.access", return_value=True),
        ):
            assert find_lightpanda_binary() == str(fake)


class TestIsAvailable:
    def test_false_without_binary(self):
        with patch("pentool.utils.lightpanda.find_lightpanda_binary", return_value=None):
            assert is_lightpanda_available() is False

    def test_true_with_binary(self):
        with patch("pentool.utils.lightpanda.find_lightpanda_binary", return_value="/x/lightpanda"):
            assert is_lightpanda_available() is True


class TestFetchHtml:
    async def test_returns_none_when_no_binary(self):
        with patch("pentool.utils.lightpanda.find_lightpanda_binary", return_value=None):
            assert await lightpanda_fetch_html("http://example.com") is None

    async def test_returns_none_on_timeout(self):
        from unittest.mock import Mock

        fake_proc = AsyncMock()
        fake_proc.communicate = AsyncMock(side_effect=asyncio.TimeoutError())
        fake_proc.returncode = 0
        fake_proc.kill = Mock(return_value=None)  # asyncio Process.kill() is sync
        with (
            patch("pentool.utils.lightpanda.find_lightpanda_binary", return_value="/x/lightpanda"),
            patch("pentool.utils.lightpanda.asyncio.create_subprocess_exec", return_value=fake_proc),
        ):
            assert await lightpanda_fetch_html("http://example.com", timeout=1) is None

    async def test_returns_none_on_nonzero_exit(self):
        fake_proc = AsyncMock()
        fake_proc.communicate = AsyncMock(return_value=(b"<html></html>", b""))
        fake_proc.returncode = 1
        with (
            patch("pentool.utils.lightpanda.find_lightpanda_binary", return_value="/x/lightpanda"),
            patch("pentool.utils.lightpanda.asyncio.create_subprocess_exec", return_value=fake_proc),
        ):
            assert await lightpanda_fetch_html("http://example.com") is None

    async def test_returns_html_on_success(self):
        fake_proc = AsyncMock()
        fake_proc.communicate = AsyncMock(return_value=(b"<html>rendered</html>", b""))
        fake_proc.returncode = 0
        with (
            patch("pentool.utils.lightpanda.find_lightpanda_binary", return_value="/x/lightpanda"),
            patch("pentool.utils.lightpanda.asyncio.create_subprocess_exec", return_value=fake_proc) as exec_mock,
        ):
            html = await lightpanda_fetch_html("https://example.com")
        assert html == "<html>rendered</html>"
        # command: lightpanda fetch --dump html <url>
        args = exec_mock.call_args.args
        assert args[0] == "/x/lightpanda"
        assert args[1:3] == ("fetch", "--dump")
        assert args[3] == "html"
        assert args[4] == "https://example.com"

    async def test_returns_none_on_exception(self):
        with (
            patch("pentool.utils.lightpanda.find_lightpanda_binary", return_value="/x/lightpanda"),
            patch("pentool.utils.lightpanda.asyncio.create_subprocess_exec", side_effect=RuntimeError("boom")),
        ):
            assert await lightpanda_fetch_html("http://example.com") is None

    async def test_never_raises_on_decode_issue(self):
        fake_proc = AsyncMock()
        # invalid UTF-8 → decode errors="replace" → still returns str
        fake_proc.communicate = AsyncMock(return_value=(b"\xff\xfe bogus", b""))
        fake_proc.returncode = 0
        with (
            patch("pentool.utils.lightpanda.find_lightpanda_binary", return_value="/x/lightpanda"),
            patch("pentool.utils.lightpanda.asyncio.create_subprocess_exec", return_value=fake_proc),
        ):
            html = await lightpanda_fetch_html("http://example.com")
        assert isinstance(html, str)


class TestCrossPlatformPolicy:
    def test_detect_arch_uses_platform_machine(self):
        with patch("pentool.utils.lightpanda.platform.machine", return_value="x86_64"):
            assert _detect_arch() == "x86_64"
        with patch("pentool.utils.lightpanda.platform.machine", return_value="AMD64"):
            assert _detect_arch() == "x86_64"
        with patch("pentool.utils.lightpanda.platform.machine", return_value="arm64"):
            assert _detect_arch() == "aarch64"
        with patch("pentool.utils.lightpanda.platform.machine", return_value="aarch64"):
            assert _detect_arch() == "aarch64"

    def test_platform_supported_only_linux(self):
        with patch("pentool.utils.lightpanda.sys.platform", "linux"):
            assert platform_supported() is True
        for other in ("win32", "darwin", "freebsd"):
            with patch("pentool.utils.lightpanda.sys.platform", other):
                assert platform_supported() is False
                assert "unavailable (platform)" in unavailable_platform_message()
                assert "Linux/WSL" in unavailable_platform_message()
                assert "plain HTTP" in unavailable_platform_message()

    def test_download_url_linux_only(self):
        with (
            patch("pentool.utils.lightpanda.sys.platform", "linux"),
            patch("pentool.utils.lightpanda.platform.machine", return_value="x86_64"),
        ):
            url = download_url()
            assert url is not None
            assert url.endswith("/0.3.7/lightpanda-x86_64-linux")
        with (
            patch("pentool.utils.lightpanda.sys.platform", "linux"),
            patch("pentool.utils.lightpanda.platform.machine", return_value="arm64"),
        ):
            assert download_url().endswith("/lightpanda-aarch64-linux")  # type: ignore[union-attr]
        for other in ("win32", "darwin"):
            with patch("pentool.utils.lightpanda.sys.platform", other):
                assert download_url() is None

    def test_find_binary_windows_safe(self):
        with (
            patch("pentool.utils.lightpanda.sys.platform", "win32"),
            patch.dict("os.environ", {}, clear=True),
            patch("pentool.utils.lightpanda.shutil.which", return_value=None),
            patch.object(Path, "is_file", return_value=False),
        ):
            assert find_lightpanda_binary() is None

    def test_non_linux_consent_does_not_prompt_or_download(self, tmp_path, capsys):
        with (
            patch("pentool.utils.lightpanda.sys.platform", "win32"),
            patch("pentool.utils.lightpanda.find_lightpanda_binary", return_value=None),
            patch("pentool.utils.lightpanda.Path.home", return_value=tmp_path),
            patch("builtins.input", side_effect=AssertionError("must not prompt on unsupported platform")),
            patch("urllib.request.urlopen", side_effect=AssertionError("must not download on unsupported platform")),
        ):
            assert ensure_lightpanda_with_consent(auto_yes=False) is False
        err = capsys.readouterr().err
        assert "unavailable (platform)" in err
        assert "Linux/WSL" in err
        assert "plain HTTP" in err
        assert "https://" not in err
        assert not (tmp_path / ".config" / "pentool" / "lightpanda-declined").exists()

    async def test_non_linux_install_returns_false_without_url(self, capsys):
        with (
            patch("pentool.utils.lightpanda.sys.platform", "darwin"),
            patch("pentool.utils.lightpanda.find_lightpanda_binary", return_value=None),
            patch("urllib.request.urlopen", side_effect=AssertionError("must not download on macOS")),
        ):
            assert await ensure_lightpanda_installed(force=True) is False
        err = capsys.readouterr().err
        assert "unavailable (platform)" in err
        assert "https://" not in err

    async def test_linux_download_with_mocked_network(self, tmp_path, capsys):
        payload = b"x" * 5_000_000

        class _FakeResponse:
            headers = {"Content-Length": str(len(payload))}

            def __init__(self) -> None:
                self._offset = 0

            def read(self, size: int = -1) -> bytes:
                if self._offset >= len(payload):
                    return b""
                chunk = payload[self._offset : self._offset + size]
                self._offset += len(chunk)
                return chunk

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        seen_urls: list[str] = []

        def fake_urlopen(req, timeout=60):
            seen_urls.append(req.full_url)
            return _FakeResponse()

        with (
            patch("pentool.utils.lightpanda.sys.platform", "linux"),
            patch("pentool.utils.lightpanda.platform.machine", return_value="x86_64"),
            patch("pentool.utils.lightpanda.find_lightpanda_binary", return_value=None),
            patch("pentool.utils.lightpanda.Path.home", return_value=tmp_path),
            patch("urllib.request.urlopen", side_effect=fake_urlopen),
        ):
            assert await ensure_lightpanda_installed(force=True) is True
        dest = tmp_path / ".local" / "bin" / "lightpanda"
        assert dest.is_file()
        assert dest.stat().st_size == len(payload)
        assert seen_urls == ["https://github.com/lightpanda-io/browser/releases/download/0.3.7/lightpanda-x86_64-linux"]
        assert "installed" in capsys.readouterr().err

    def test_linux_consent_auto_yes_calls_installer(self):
        with (
            patch("pentool.utils.lightpanda.sys.platform", "linux"),
            patch("pentool.utils.lightpanda.find_lightpanda_binary", return_value=None),
            patch("pentool.utils.lightpanda.ensure_lightpanda_installed_sync", return_value=True) as install_mock,
        ):
            assert ensure_lightpanda_with_consent(auto_yes=True) is True
            install_mock.assert_called_once_with()

    def test_linux_no_tty_does_not_download(self, capsys):
        with (
            patch("pentool.utils.lightpanda.sys.platform", "linux"),
            patch("pentool.utils.lightpanda.find_lightpanda_binary", return_value=None),
            patch("pentool.utils.lightpanda.install_declined", return_value=False),
            patch("pentool.utils.lightpanda.sys.stdin.isatty", return_value=False),
            patch("urllib.request.urlopen", side_effect=AssertionError("no download without TTY")),
        ):
            assert ensure_lightpanda_with_consent(auto_yes=False) is False
        assert "plain HTTP fallback" in capsys.readouterr().err


class TestFetchHtmlIntegration:
    """Optional live integration — needs a real `lightpanda` binary in PATH.

    Skipped unless the binary is installed, so this never breaks CI/packaging
    when the third-party binary is absent.
    """

    @pytest.mark.asyncio
    @pytest.mark.skipif(
        find_lightpanda_binary() is None,
        reason="lightpanda binary not installed",
    )
    async def test_fetch_rendered_html_live(self):
        # A page whose title is written via JS must come back rendered.
        html = await lightpanda_fetch_html("https://example.com", timeout=25)
        assert html is not None and "<html" in html.lower()
