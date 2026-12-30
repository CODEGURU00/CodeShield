"""Tests for sanitizing gzip tarballs (GitHub-style archives) into ZIP files."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from codeshield_engine.errors import ARCHIVE_INVALID, ARCHIVE_SYMLINK, ARCHIVE_TOO_LARGE, ArchiveError
from codeshield_engine.sandbox import ExtractionLimits, safe_extract_zip, safe_tar_gz_to_zip


def _make_tar_gz(path: Path, entries: list[tuple[str, bytes | None, str]]) -> Path:
    """Create a tar.gz from ``(name, data_or_None, kind)`` tuples; kind: file|dir|symlink|hardlink."""
    with tarfile.open(path, "w:gz") as tf:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name=name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tf.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = "repo-1/README.md"
                tf.addfile(info)
            else:
                payload = data or b""
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
    return path


def test_valid_tar_gz_becomes_extractable_zip(tmp_path: Path) -> None:
    tar_path = _make_tar_gz(
        tmp_path / "repo.tar.gz",
        [
            ("owner-repo-abc123/", None, "dir"),
            ("owner-repo-abc123/package.json", b'{"name":"demo"}', "file"),
            ("owner-repo-abc123/src/index.js", b"console.log(1)\n", "file"),
        ],
    )
    zip_path = tmp_path / "repo.zip"
    stats = safe_tar_gz_to_zip(tar_path, zip_path)
    assert stats.file_count == 2
    assert stats.total_bytes == len(b'{"name":"demo"}') + len(b"console.log(1)\n")

    out_dir = tmp_path / "extracted"
    extracted = safe_extract_zip(zip_path, out_dir)
    assert extracted.file_count == 2
    assert (out_dir / "owner-repo-abc123" / "package.json").read_bytes() == b'{"name":"demo"}'
    assert (out_dir / "owner-repo-abc123" / "src" / "index.js").read_bytes() == b"console.log(1)\n"


def test_tar_gz_symlink_is_rejected_and_output_removed(tmp_path: Path) -> None:
    tar_path = _make_tar_gz(
        tmp_path / "repo.tar.gz",
        [
            ("repo/README.md", b"hi", "file"),
            ("repo/link", None, "symlink"),
        ],
    )
    zip_path = tmp_path / "repo.zip"
    with pytest.raises(ArchiveError) as excinfo:
        safe_tar_gz_to_zip(tar_path, zip_path)
    assert excinfo.value.code == ARCHIVE_SYMLINK
    assert not zip_path.exists()


def test_tar_gz_hardlink_is_rejected(tmp_path: Path) -> None:
    tar_path = _make_tar_gz(
        tmp_path / "repo.tar.gz",
        [
            ("repo/README.md", b"hi", "file"),
            ("repo/other", None, "hardlink"),
        ],
    )
    with pytest.raises(ArchiveError) as excinfo:
        safe_tar_gz_to_zip(tar_path, tmp_path / "repo.zip")
    assert excinfo.value.code == ARCHIVE_SYMLINK


@pytest.mark.parametrize(
    "name",
    ["../escape.txt", "/etc/passwd", "repo/../../escape.txt", "C:/windows/win.ini", "repo\\escape.txt"],
)
def test_tar_gz_traversal_names_are_rejected(tmp_path: Path, name: str) -> None:
    tar_path = _make_tar_gz(tmp_path / "repo.tar.gz", [("repo/ok.txt", b"ok", "file"), (name, b"bad", "file")])
    with pytest.raises(ArchiveError):
        safe_tar_gz_to_zip(tar_path, tmp_path / "repo.zip")


def test_tar_gz_without_files_is_rejected(tmp_path: Path) -> None:
    tar_path = _make_tar_gz(tmp_path / "repo.tar.gz", [("repo/", None, "dir")])
    with pytest.raises(ArchiveError) as excinfo:
        safe_tar_gz_to_zip(tar_path, tmp_path / "repo.zip")
    assert excinfo.value.code == ARCHIVE_INVALID


def test_invalid_tar_gz_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.tar.gz"
    bad.write_bytes(b"this is not a gzip archive")
    with pytest.raises(ArchiveError) as excinfo:
        safe_tar_gz_to_zip(bad, tmp_path / "out.zip")
    assert excinfo.value.code == ARCHIVE_INVALID


def test_tar_gz_limits_are_enforced(tmp_path: Path) -> None:
    tar_path = _make_tar_gz(tmp_path / "repo.tar.gz", [("repo/big.txt", b"x" * 2048, "file")])
    limits = ExtractionLimits(max_file_bytes=1024, max_total_bytes=10_000)
    with pytest.raises(ArchiveError) as excinfo:
        safe_tar_gz_to_zip(tar_path, tmp_path / "repo.zip", limits=limits)
    assert excinfo.value.code == ARCHIVE_TOO_LARGE
