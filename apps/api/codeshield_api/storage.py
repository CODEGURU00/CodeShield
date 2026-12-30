"""Private file storage for repository archives and generated reports."""

from __future__ import annotations

import hashlib
import os
import re
import uuid
import zipfile
from pathlib import Path
from typing import BinaryIO

from .config import get_settings
from .errors import ApiError

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_CHUNK = 1024 * 1024


def sanitize_filename(name: str, *, fallback: str = "file") -> str:
    base = os.path.basename((name or "").replace("\\", "/")).strip()
    base = _SAFE_NAME_RE.sub("_", base).strip("._")
    if not base:
        base = fallback
    return base[:120]


def _ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def repository_archive_path(organization_id: uuid.UUID, repository_id: uuid.UUID) -> Path:
    base = _ensure_dir(get_settings().upload_dir / str(organization_id))
    resolved_base = base.resolve()
    target = (base / f"{repository_id}.zip").resolve()
    if resolved_base not in target.parents:
        raise ApiError(400, "invalid_path", "Invalid storage path.")
    return target


def report_file_path(organization_id: uuid.UUID, report_id: uuid.UUID, extension: str) -> Path:
    if extension not in {"json", "pdf"}:
        raise ApiError(400, "invalid_format", "Unsupported report format.")
    base = _ensure_dir(get_settings().report_dir / str(organization_id))
    target = (base / f"{report_id}.{extension}").resolve()
    if base.resolve() not in target.parents:
        raise ApiError(400, "invalid_path", "Invalid storage path.")
    return target


def streaming_size(file_obj: BinaryIO, max_bytes: int) -> int:
    """Return size of a seekable upload without loading it into memory."""
    try:
        current = file_obj.tell()
        file_obj.seek(0, os.SEEK_END)
        size = file_obj.tell()
        file_obj.seek(current)
    except (OSError, AttributeError):
        return -1
    return size


def save_zip_upload(file_obj: BinaryIO, dest: Path, *, max_bytes: int) -> tuple[str, int]:
    """Stream an uploaded ZIP to ``dest``, enforcing size and ZIP structure limits."""
    digest = hashlib.sha256()
    total = 0
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".part")
    try:
        with open(tmp, "wb") as handle:
            while True:
                chunk = file_obj.read(_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ApiError(
                        413,
                        "file_too_large",
                        f"Upload exceeds the {max_bytes // (1024 * 1024)} MiB limit.",
                    )
                digest.update(chunk)
                handle.write(chunk)
        if total == 0:
            raise ApiError(400, "empty_upload", "Uploaded file is empty.")
        _validate_uploaded_zip(tmp)
        os.replace(tmp, dest)
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass
        return digest.hexdigest(), total
    except BaseException:
        for candidate in (tmp,):
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def _validate_uploaded_zip(path: Path) -> None:
    if not zipfile.is_zipfile(path):
        raise ApiError(400, "invalid_archive", "Uploaded file is not a valid ZIP archive.")
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
    except (zipfile.BadZipFile, OSError) as exc:
        raise ApiError(400, "invalid_archive", "Uploaded file is not a readable ZIP archive.") from exc
    if not infos:
        raise ApiError(400, "invalid_archive", "ZIP archive contains no files.")
    if len(infos) > 20_000:
        raise ApiError(400, "invalid_archive", "ZIP archive contains too many entries.")
    for info in infos:
        if info.flag_bits & 0x1:
            raise ApiError(400, "encrypted_archive", "Encrypted ZIP archives are not supported.")
        # ``filename`` is normalized by zipfile on Windows (backslashes become
        # forward slashes), so also inspect the raw ``orig_filename`` bytes.
        for name in {info.filename, getattr(info, "orig_filename", "") or info.filename}:
            if "\x00" in name or "\\" in name:
                raise ApiError(400, "invalid_archive", "ZIP archive contains a forbidden entry name.")
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in name.split("/"):
                raise ApiError(400, "invalid_archive", "ZIP archive contains an unsafe path.")


def delete_repository_archive(archive_path: str | None) -> None:
    if not archive_path:
        return
    try:
        Path(archive_path).resolve().unlink(missing_ok=True)
    except OSError:
        pass
