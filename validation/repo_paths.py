"""Repository path guards (stdlib only)."""

from __future__ import annotations

from pathlib import Path


def repo_root_from_validation() -> Path:
    return Path(__file__).resolve().parent.parent


def resolve_work_dir(path: str | Path, repo_root: Path | None = None) -> Path:
    root = repo_root or repo_root_from_validation()
    candidate = Path(path).expanduser().resolve()
    if is_path_inside_repo(candidate, root):
        raise ValueError(
            f"work-dir must be outside the repository root ({root}); got {candidate}"
        )
    return candidate


def is_path_inside_repo(path: Path, repo_root: Path) -> bool:
    try:
        path.resolve().relative_to(repo_root.resolve())
    except ValueError:
        return False
    return True
