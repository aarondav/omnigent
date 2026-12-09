"""Keep native policy enforcement code outside every sandbox write grant."""

from __future__ import annotations

import shutil
import site
import sys
import sysconfig
from pathlib import Path

from omnigent.inner.sandbox import SandboxPolicy, _launcher_path_variants


def reject_native_trusted_code_writes(policy: SandboxPolicy, command: str) -> None:
    """Refuse writes overlapping the interpreter, harness or native CLI installations."""
    protected = {
        Path(sys.prefix),
        Path(sys.base_prefix),
        Path(sys.exec_prefix),
        Path(sys.base_exec_prefix),
        Path(__file__).absolute().parents[1],
        *(Path(path) for path in site.getsitepackages()),
        *(Path(path) for path in sysconfig.get_paths().values()),
    }
    for executable in (sys.executable, command, "claude", "codex"):
        resolved = shutil.which(executable)
        if resolved is None:
            if executable == command:
                raise ValueError(f"Cannot locate native trusted code: {command}")
            continue
        for path in _launcher_path_variants(Path(resolved)):
            protected.add(path.parent)
            if path.parent.parent != Path("/"):
                protected.add(path.parent.parent)
    trusted = {variant for path in protected for variant in _launcher_path_variants(path)}
    for grant in [*policy.write_roots, *policy.write_files]:
        for path in _launcher_path_variants(grant):
            if any(path.is_relative_to(root) or root.is_relative_to(path) for root in trusted):
                raise ValueError(f"Native trusted code overlaps sandbox write grant: {grant}")
