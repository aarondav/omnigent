"""Paths for bridge inputs that sandboxed hooks may read but must not change."""

from pathlib import Path


def readonly_bridge_dir(bridge_dir: Path) -> Path:
    return bridge_dir.with_name(f"{bridge_dir.name}-readonly")


def readonly_bridge_path(bridge_dir: Path, filename: str) -> Path:
    directory = readonly_bridge_dir(bridge_dir)
    return (directory if directory.is_dir() else bridge_dir) / filename
