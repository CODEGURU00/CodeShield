"""Archive extraction and subprocess hardening tests."""

from __future__ import annotations

import os
import stat
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from codeshield_engine.errors import (
    ARCHIVE_BOMB,
    ARCHIVE_ENCRYPTED,
    ARCHIVE_INVALID,
    ARCHIVE_PATH_TRAVERSAL,
    ARCHIVE_SYMLINK,
    ARCHIVE_TOO_LARGE,
    ARCHIVE_TOO_MANY_ENTRIES,
    ArchiveError,
    CommandError,
)
from codeshield_engine.sandbox import (
    ExtractionLimits,
    _validate_member,
    rmtree_writable,
    run_command,
    safe_extract_zip,
    sanitized_env,
    single_root_dir,
)


def _write_zip(path: Path, entries: list[tuple[str, bytes]], *, compression: int = zipfile.ZIP_DEFLATED) -> Path:
    with zipfile.ZipFile(path, "w", compression=compression) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return path


def test_extracts_nested_tree_and_makes_it_readonly(tmp_path: Path) -> None:
    archive = _write_zip(
        tmp_path / "repo.zip",
        [
            ("project/package.json", b'{"name":"demo"}'),
            ("project/src/index.js", b"console.log('hi')\n"),
        ],
    )
    dest = tmp_path / "out"
    stats = safe_extract_zip(archive, dest)
    assert stats.file_count == 2
    assert stats.total_bytes == len(b'{"name":"demo"}') + len(b"console.log('hi')\n")
    root = single_root_dir(dest)
    assert root.name == "project"
    target = root / "src" / "index.js"
    assert target.read_bytes() == b"console.log('hi')\n"
    mode = os.stat(target).st_mode
    assert mode & stat.S_IWUSR == 0
    rmtree_writable(dest)
    assert not dest.exists()


@pytest.mark.parametrize(
    "member",
    [
        "../escape.txt",
        "project/../../escape.txt",
        "/absolute.txt",
        "C:/windows/evil.txt",
        "project\\..\\escape.txt",
    ],
)
def test_rejects_path_traversal_and_absolute_paths(tmp_path: Path, member: str) -> None:
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("project/ok.txt", "ok")
        zf.writestr(member, "evil")
    with pytest.raises(ArchiveError) as excinfo:
        safe_extract_zip(archive, tmp_path / "out")
    assert excinfo.value.code == ARCHIVE_PATH_TRAVERSAL
    assert not (tmp_path / "escape.txt").exists()


def test_rejects_nul_byte_in_member_name() -> None:
    # Python's zipfile truncates names at NUL on write and read, so the
    # validator is exercised directly with a member metadata object.
    fake = SimpleNamespace(
        filename="bad\x00name.txt",
        flag_bits=0,
        external_attr=0,
        file_size=4,
        compress_size=4,
        is_dir=lambda: False,
    )
    with pytest.raises(ArchiveError) as excinfo:
        _validate_member(fake, ExtractionLimits(), 0)  # type: ignore[arg-type]
    assert excinfo.value.code == ARCHIVE_PATH_TRAVERSAL


def test_rejects_symlink_entries(tmp_path: Path) -> None:
    archive = tmp_path / "link.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        info = zipfile.ZipInfo("repo/link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(ArchiveError) as excinfo:
        safe_extract_zip(archive, tmp_path / "out")
    assert excinfo.value.code == ARCHIVE_SYMLINK


def test_rejects_encrypted_entries(tmp_path: Path) -> None:
    archive = tmp_path / "enc.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("repo/secret.txt", "data")
    # zipfile clears the encryption flag when writing, so set the general
    # purpose bit in both the local header (offset 6) and central directory
    # header (offset 8) to simulate an encrypted entry.
    raw = bytearray(archive.read_bytes())
    local = raw.find(b"PK\x03\x04")
    central = raw.find(b"PK\x01\x02")
    assert local >= 0 and central >= 0
    raw[local + 6] |= 0x1
    raw[central + 8] |= 0x1
    archive.write_bytes(bytes(raw))
    with pytest.raises(ArchiveError) as excinfo:
        safe_extract_zip(archive, tmp_path / "out")
    assert excinfo.value.code == ARCHIVE_ENCRYPTED


def test_rejects_too_many_entries(tmp_path: Path) -> None:
    archive = _write_zip(tmp_path / "many.zip", [(f"repo/f{i}.txt", b"x") for i in range(4)])
    with pytest.raises(ArchiveError) as excinfo:
        safe_extract_zip(archive, tmp_path / "out", limits=ExtractionLimits(max_entries=3))
    assert excinfo.value.code == ARCHIVE_TOO_MANY_ENTRIES


def test_rejects_oversized_file_and_total(tmp_path: Path) -> None:
    archive = _write_zip(tmp_path / "big.zip", [("repo/a.txt", b"a" * 5000)])
    with pytest.raises(ArchiveError) as excinfo:
        safe_extract_zip(archive, tmp_path / "out1", limits=ExtractionLimits(max_file_bytes=1000))
    assert excinfo.value.code == ARCHIVE_TOO_LARGE

    with pytest.raises(ArchiveError) as excinfo2:
        safe_extract_zip(
            archive,
            tmp_path / "out2",
            limits=ExtractionLimits(max_file_bytes=10_000, max_total_bytes=2000),
        )
    assert excinfo2.value.code == ARCHIVE_TOO_LARGE


def test_rejects_compression_bomb_ratio(tmp_path: Path) -> None:
    archive = _write_zip(tmp_path / "bomb.zip", [("repo/zeros.txt", b"\x00" * (4 * 1024 * 1024))])
    limits = ExtractionLimits(
        max_file_bytes=10 * 1024 * 1024,
        max_total_bytes=20 * 1024 * 1024,
        ratio_check_min_bytes=1024 * 1024,
        max_compression_ratio=200,
    )
    with pytest.raises(ArchiveError) as excinfo:
        safe_extract_zip(archive, tmp_path / "out", limits=limits)
    assert excinfo.value.code == ARCHIVE_BOMB


def test_rejects_invalid_and_empty_archives(tmp_path: Path) -> None:
    bad = tmp_path / "notazip.zip"
    bad.write_bytes(b"this is not a zip")
    with pytest.raises(ArchiveError) as excinfo:
        safe_extract_zip(bad, tmp_path / "out")
    assert excinfo.value.code == ARCHIVE_INVALID

    empty = _write_zip(tmp_path / "empty.zip", [("repo/", b"")])
    with pytest.raises(ArchiveError) as excinfo2:
        safe_extract_zip(empty, tmp_path / "out2")
    assert excinfo2.value.code == ARCHIVE_INVALID


def test_single_root_dir_behaviour(tmp_path: Path) -> None:
    wrapped = tmp_path / "wrapped"
    (wrapped / "project").mkdir(parents=True)
    assert single_root_dir(wrapped) == wrapped / "project"
    flat = tmp_path / "flat"
    flat.mkdir()
    (flat / "a.txt").write_text("a")
    (flat / "b").mkdir()
    assert single_root_dir(flat) == flat
    with pytest.raises(ArchiveError):
        single_root_dir(flat, require=True)


def test_sanitized_env_drops_server_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CODESHIELD_FAKE_SECRET", "do-not-leak")
    env = sanitized_env({"EXTRA": "1"})
    assert "CODESHIELD_FAKE_SECRET" not in env
    assert env["EXTRA"] == "1"


def test_run_command_success_and_validation() -> None:
    result = run_command([sys.executable, "-c", "print('hello-engine')"], timeout=30)
    assert result.returncode == 0
    assert "hello-engine" in result.stdout
    with pytest.raises(ValueError):
        run_command(["echo hi && whoami"])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        run_command([])


def test_run_command_timeout_and_unavailable() -> None:
    with pytest.raises(CommandError) as excinfo:
        run_command([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.4, error_prefix="TEST")
    assert excinfo.value.code == "TEST_TIMEOUT"

    with pytest.raises(CommandError) as excinfo2:
        run_command(["definitely-not-a-real-binary-xyz-123"], timeout=5, error_cls=CommandError, error_prefix="SCANNER")
    assert excinfo2.value.code == "SCANNER_UNAVAILABLE"
