"""Hardened archive extraction and bounded subprocess execution.

Repository archives are untrusted input. These helpers are the only places
where archive bytes are turned into files or where scanner binaries are run.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

from .errors import (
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

# Environment variables that are safe to expose to scanners and dependency
# resolution tools. Everything else (API keys, database URLs, tokens) stays
# in the parent process only.
_ENV_ALLOWLIST = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "PYTHONIOENCODING",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
)


def sanitized_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a minimal environment without server-side secrets."""
    env = {key: os.environ[key] for key in _ENV_ALLOWLIST if key in os.environ}
    if extra:
        env.update(extra)
    return env


@dataclass(frozen=True)
class ExtractionLimits:
    max_entries: int = 20_000
    max_total_bytes: int = 200 * 1024 * 1024  # 200 MiB uncompressed
    max_file_bytes: int = 20 * 1024 * 1024
    max_compression_ratio: int = 200
    ratio_check_min_bytes: int = 1024 * 1024


@dataclass(frozen=True)
class ExtractionStats:
    file_count: int
    total_bytes: int


def _validate_member(info: zipfile.ZipInfo, limits: ExtractionLimits, total_declared: int) -> int:
    name = info.filename
    if "\x00" in name or "\\" in name:
        raise ArchiveError(ARCHIVE_PATH_TRAVERSAL, "Archive entry contains a forbidden path separator.")
    if name.startswith("/") or (len(name) >= 2 and name[1] == ":" and name[0].isalpha()):
        raise ArchiveError(ARCHIVE_PATH_TRAVERSAL, "Archive entry uses an absolute path.")
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise ArchiveError(ARCHIVE_PATH_TRAVERSAL, "Archive entry attempts directory traversal.")
    if not parts:
        return 0

    if info.flag_bits & 0x1:
        raise ArchiveError(ARCHIVE_ENCRYPTED, "Encrypted archives are not supported.")

    unix_mode = (info.external_attr >> 16) & 0xFFFF
    file_type = stat.S_IFMT(unix_mode)
    if file_type == stat.S_IFLNK:
        raise ArchiveError(ARCHIVE_SYMLINK, "Archive contains symbolic links, which are not allowed.")
    if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
        raise ArchiveError(ARCHIVE_INVALID, "Archive contains special files, which are not allowed.")
    if not info.is_dir() and file_type == stat.S_IFDIR:
        raise ArchiveError(ARCHIVE_INVALID, "Archive entry has inconsistent type metadata.")

    if info.is_dir():
        return 0

    if info.file_size > limits.max_file_bytes:
        raise ArchiveError(ARCHIVE_TOO_LARGE, "Archive entry exceeds the maximum allowed file size.")
    new_total = total_declared + info.file_size
    if new_total > limits.max_total_bytes:
        raise ArchiveError(ARCHIVE_TOO_LARGE, "Archive exceeds the maximum uncompressed size.")
    if (
        info.file_size >= limits.ratio_check_min_bytes
        and info.compress_size > 0
        and info.file_size / info.compress_size > limits.max_compression_ratio
    ):
        raise ArchiveError(ARCHIVE_BOMB, "Archive entry has a suspicious compression ratio.")
    return info.file_size


def safe_extract_zip(
    archive_path: str | os.PathLike[str],
    dest_dir: str | os.PathLike[str],
    *,
    limits: ExtractionLimits | None = None,
) -> ExtractionStats:
    """Extract a ZIP archive defensively.

    Rejects traversal, absolute/drive paths, symlinks, special files, encrypted
    entries, oversized archives and zip bombs. Byte counts are enforced while
    streaming so forged headers cannot bypass limits.
    """
    limits = limits or ExtractionLimits()
    dest = Path(dest_dir).resolve()
    dest.mkdir(parents=True, exist_ok=True)

    try:
        zf = zipfile.ZipFile(archive_path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ArchiveError(ARCHIVE_INVALID, "The uploaded file is not a valid ZIP archive.") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > limits.max_entries:
            raise ArchiveError(ARCHIVE_TOO_MANY_ENTRIES, "Archive contains too many entries.")

        total_declared = 0
        for info in infos:
            total_declared += _validate_member(info, limits, total_declared)

        file_count = 0
        total_written = 0
        dest_root = dest.resolve()
        for info in infos:
            parts = [part for part in info.filename.split("/") if part not in ("", ".")]
            if not parts:
                continue
            target = (dest / Path(*parts)).resolve()
            if dest_root not in target.parents and target != dest_root:
                raise ArchiveError(ARCHIVE_PATH_TRAVERSAL, "Archive entry escapes the extraction directory.")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            try:
                with zf.open(info, "r") as src, open(target, "wb") as out:
                    while True:
                        chunk = src.read(64 * 1024)
                        if not chunk:
                            break
                        written += len(chunk)
                        total_written += len(chunk)
                        if written > limits.max_file_bytes:
                            raise ArchiveError(ARCHIVE_TOO_LARGE, "Archive entry exceeds the maximum allowed file size.")
                        if total_written > limits.max_total_bytes:
                            raise ArchiveError(ARCHIVE_TOO_LARGE, "Archive exceeds the maximum uncompressed size.")
                        out.write(chunk)
            except ArchiveError:
                raise
            except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
                raise ArchiveError(ARCHIVE_INVALID, "Archive entry could not be extracted safely.") from exc
            file_count += 1

    if file_count == 0:
        raise ArchiveError(ARCHIVE_INVALID, "Archive does not contain any files.")

    make_tree_readonly(dest)
    return ExtractionStats(file_count=file_count, total_bytes=total_written)


def _safe_member_parts(name: str) -> list[str]:
    if "\x00" in name or "\\" in name:
        raise ArchiveError(ARCHIVE_PATH_TRAVERSAL, "Archive entry contains a forbidden path separator.")
    if name.startswith("/") or (len(name) >= 2 and name[1] == ":" and name[0].isalpha()):
        raise ArchiveError(ARCHIVE_PATH_TRAVERSAL, "Archive entry uses an absolute path.")
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise ArchiveError(ARCHIVE_PATH_TRAVERSAL, "Archive entry attempts directory traversal.")
    return parts


def safe_tar_gz_to_zip(
    tar_path: str | os.PathLike[str],
    zip_dest: str | os.PathLike[str],
    *,
    limits: ExtractionLimits | None = None,
) -> ExtractionStats:
    """Repackage a gzip-compressed tarball (e.g. GitHub tarball) as a sanitized ZIP.

    The output contains only regular files and directories with validated relative
    paths; links, devices, oversized members and traversal names are rejected.
    """
    import tarfile

    limits = limits or ExtractionLimits()
    file_count = 0
    total_bytes = 0
    try:
        archive = tarfile.open(tar_path, mode="r:gz")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ArchiveError(ARCHIVE_INVALID, "The downloaded repository archive is not a valid tar.gz file.") from exc

    try:
        with archive, zipfile.ZipFile(zip_dest, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            members = archive.getmembers()
            if len(members) > limits.max_entries:
                raise ArchiveError(ARCHIVE_TOO_MANY_ENTRIES, "Archive contains too many entries.")
            for member in members:
                parts = _safe_member_parts(member.name)
                if not parts:
                    continue
                if member.isdir():
                    zf.writestr("/".join(parts) + "/", b"")
                    continue
                if member.issym() or member.islnk():
                    raise ArchiveError(ARCHIVE_SYMLINK, "Archive contains links, which are not allowed.")
                if not member.isfile():
                    raise ArchiveError(ARCHIVE_INVALID, "Archive contains special files, which are not allowed.")
                if member.size > limits.max_file_bytes:
                    raise ArchiveError(ARCHIVE_TOO_LARGE, "Archive entry exceeds the maximum allowed file size.")
                if total_bytes + member.size > limits.max_total_bytes:
                    raise ArchiveError(ARCHIVE_TOO_LARGE, "Archive exceeds the maximum uncompressed size.")
                source = archive.extractfile(member)
                if source is None:
                    raise ArchiveError(ARCHIVE_INVALID, "Archive entry could not be read safely.")
                data = source.read(limits.max_file_bytes + 1)
                if len(data) > limits.max_file_bytes:
                    raise ArchiveError(ARCHIVE_TOO_LARGE, "Archive entry exceeds the maximum allowed file size.")
                total_bytes += len(data)
                if total_bytes > limits.max_total_bytes:
                    raise ArchiveError(ARCHIVE_TOO_LARGE, "Archive exceeds the maximum uncompressed size.")
                zf.writestr("/".join(parts), data)
                file_count += 1
    except ArchiveError:
        try:
            Path(zip_dest).unlink(missing_ok=True)
        except OSError:
            pass
        raise
    except (tarfile.TarError, OSError, EOFError, zipfile.BadZipFile) as exc:
        try:
            Path(zip_dest).unlink(missing_ok=True)
        except OSError:
            pass
        raise ArchiveError(ARCHIVE_INVALID, "The repository archive could not be processed safely.") from exc

    if file_count == 0:
        try:
            Path(zip_dest).unlink(missing_ok=True)
        except OSError:
            pass
        raise ArchiveError(ARCHIVE_INVALID, "Archive does not contain any files.")
    return ExtractionStats(file_count=file_count, total_bytes=total_bytes)


def single_root_dir(extract_dir: str | os.PathLike[str], *, require: bool = False) -> Path:
    """Return the only top-level directory if the archive wrapped everything in one."""
    root = Path(extract_dir)
    entries = list(root.iterdir())
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    if require:
        raise ArchiveError(ARCHIVE_INVALID, "Expected archive to contain a single top-level directory.")
    return root


def make_tree_readonly(root: str | os.PathLike[str]) -> None:
    """Remove write permission from every file and directory in the tree."""
    base = Path(root)
    for dirpath, dirnames, filenames in os.walk(base, topdown=False):
        for filename in filenames:
            path = Path(dirpath) / filename
            try:
                os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
            except OSError:
                pass
        for dirname in dirnames:
            path = Path(dirpath) / dirname
            try:
                os.chmod(path, stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
            except OSError:
                pass
    try:
        os.chmod(base, stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    except OSError:
        pass


def make_tree_writable(root: str | os.PathLike[str]) -> None:
    """Restore write permission so an isolated workspace can be removed."""
    base = Path(root)
    if not base.exists():
        return
    for dirpath, dirnames, filenames in os.walk(base):
        try:
            os.chmod(dirpath, stat.S_IRWXU)
        except OSError:
            pass
        for filename in filenames:
            try:
                os.chmod(Path(dirpath) / filename, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass


def rmtree_writable(root: str | os.PathLike[str]) -> None:
    """Remove a tree that may contain read-only files (notably on Windows)."""
    path = Path(root)
    if not path.exists():
        return
    make_tree_writable(path)
    shutil.rmtree(path, ignore_errors=True)


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    try:
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=10,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:  # pragma: no cover - best effort cleanup
        try:
            proc.kill()
        except Exception:
            pass


_SHELL_META_IN_EXECUTABLE = re.compile(r"[&|<>^`;,\x00\r\n]|\$\(")


def _coerce_command_args(args: Sequence[str | os.PathLike[str]]) -> list[str]:
    """Validate and normalize an argument vector for ``shell=False`` execution.

    Only the executable is checked for shell metacharacters (a path must never
    contain them); non-executable arguments may legitimately contain ``;`` or
    ``$`` inside inline scripts, so they are only checked for NUL bytes.
    """
    if isinstance(args, (str, bytes)) or not args:
        raise ValueError("args must be a non-empty sequence of strings")
    out: list[str] = []
    for part in args:
        if isinstance(part, os.PathLike):
            part = os.fspath(part)
        if not isinstance(part, str):
            raise ValueError("args must be a non-empty sequence of strings")
        if "\x00" in part:
            raise ValueError("command arguments must not contain NUL bytes")
        out.append(part)
    executable = out[0]
    if not executable.strip() or _SHELL_META_IN_EXECUTABLE.search(executable):
        raise ValueError("executable must not contain shell metacharacters")
    return out


def run_command(
    args: Sequence[str | os.PathLike[str]],
    *,
    cwd: str | os.PathLike[str] | None = None,
    timeout: float = 120.0,
    env: Mapping[str, str] | None = None,
    max_output_bytes: int = 128 * 1024,
    error_cls: type[CommandError] = CommandError,
    error_prefix: str = "COMMAND",
) -> CommandResult:
    """Run an allow-listed executable without a shell and with a hard timeout.

    ``args`` is always a sequence (never a string), so no shell interpretation
    or command injection is possible. The environment is sanitized unless the
    caller supplies a complete environment via ``env``.
    """
    argv = _coerce_command_args(args)

    proc_env = sanitized_env() if env is None else dict(env)
    kwargs: dict[str, object] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "cwd": str(cwd) if cwd is not None else None,
        "env": proc_env,
        "shell": False,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
    else:
        kwargs["start_new_session"] = True

    started = time.monotonic()
    try:
        proc = subprocess.Popen(argv, **kwargs)  # noqa: S603 - args are validated & not from shell
    except OSError as exc:
        raise error_cls(f"{error_prefix}_UNAVAILABLE", f"Could not start executable: {exc.strerror or exc}") from exc

    timed_out = False
    try:
        stdout_b, stderr_b = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_process_tree(proc)
        try:
            stdout_b, stderr_b = proc.communicate(timeout=10)
        except Exception:
            stdout_b, stderr_b = b"", b""
    duration_ms = int((time.monotonic() - started) * 1000)
    stdout = (stdout_b or b"")[:max_output_bytes].decode("utf-8", errors="replace")
    stderr = (stderr_b or b"")[:max_output_bytes].decode("utf-8", errors="replace")

    if timed_out:
        raise error_cls(f"{error_prefix}_TIMEOUT", f"Command exceeded the {timeout:.0f}s execution deadline.", stage=None)

    return CommandResult(returncode=proc.returncode or 0, stdout=stdout, stderr=stderr, duration_ms=duration_ms)


def first_line(text: str, limit: int = 160) -> str:
    line = text.strip().splitlines()[0] if text.strip() else ""
    return line[:limit]
