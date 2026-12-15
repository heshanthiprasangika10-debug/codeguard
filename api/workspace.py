"""Securely materialise code to scan: clone a GitHub repo or extract an uploaded ZIP.

A security tool must be secure itself, so this module defends against:
  * Zip Slip (path traversal via '../' entries)          -> CWE-22
  * Zip bombs (huge uncompressed size / file count)        -> CWE-409
  * Command / argument injection in git clone              -> CWE-78 / CWE-88
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

GITHUB_URL = re.compile(r"^https://github\.com/(?P<owner>[A-Za-z0-9_.-]{1,100})/(?P<repo>[A-Za-z0-9_.-]{1,100}?)(?:\.git)?/?$")
BRANCH = re.compile(r"^[A-Za-z0-9._/-]{1,100}$")

MAX_ZIP_FILES = 20_000
MAX_UNZIPPED_BYTES = 300 * 1024 * 1024
CLONE_TIMEOUT_SECONDS = 180


class WorkspaceError(ValueError):
    """Raised for invalid user input (shown to the user as a 400 error)."""


def new_workspace() -> Path:
    return Path(tempfile.mkdtemp(prefix="codeguard_"))


def cleanup(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


def parse_github_url(url: str) -> tuple[str, str]:
    m = GITHUB_URL.match(url.strip())
    if not m:
        raise WorkspaceError("Enter a public GitHub repository URL like https://github.com/owner/repo")
    return m.group("owner"), m.group("repo")


def clone_github(url: str, branch: str | None, dest: Path) -> str:
    owner, repo = parse_github_url(url)
    clean_url = f"https://github.com/{owner}/{repo}.git"
    cmd = ["git", "clone", "--depth", "1", "--single-branch", "--no-tags"]
    if branch:
        if not BRANCH.match(branch) or branch.startswith("-") or ".." in branch:
            raise WorkspaceError("Invalid branch name")
        cmd += ["--branch", branch]
    cmd += ["--", clean_url, str(dest / repo)]
    try:
        # List arguments + no shell => no command injection. GIT_TERMINAL_PROMPT=0 avoids hanging on private repos.
        subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=CLONE_TIMEOUT_SECONDS,
                       env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    except FileNotFoundError as exc:
        raise WorkspaceError("git is not installed on the server") from exc
    except subprocess.TimeoutExpired as exc:
        raise WorkspaceError("Clone timed out - repository too large?") from exc
    except subprocess.CalledProcessError as exc:
        raise WorkspaceError("Could not clone repository. Is it public and is the branch correct?") from exc
    return f"{owner}/{repo}"


def extract_zip(zip_path: Path, dest: Path) -> None:
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile as exc:
        raise WorkspaceError("Uploaded file is not a valid ZIP archive") from exc

    with zf:
        members = zf.infolist()
        if len(members) > MAX_ZIP_FILES:
            raise WorkspaceError(f"ZIP has too many files (max {MAX_ZIP_FILES})")
        if sum(m.file_size for m in members) > MAX_UNZIPPED_BYTES:
            raise WorkspaceError("ZIP is too large when extracted")

        root = dest.resolve()
        for member in members:
            target = (root / member.filename).resolve()
            # Zip Slip protection: every entry must stay inside the workspace
            if target != root and root not in target.parents:
                raise WorkspaceError(f"Unsafe path in ZIP: {member.filename}")
            is_symlink = (member.external_attr >> 16) & 0o170000 == 0o120000
            if is_symlink:
                continue
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
