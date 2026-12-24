"""Keep the redaction config current: run `redctx discover-update` on new files only.

    python3 update_config.py ROOT FILE...    these files, for example from a git hook
    python3 update_config.py ROOT --watch    files added or changed from now on (Ctrl-C stops)

ROOT is the private folder that holds `.agent-context-redactor.toml`, and each
FILE is relative to it. Adapt the settings below. The output can contain raw
file names: keep it away from the agent.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

MODEL = "gemma4:e4b"
SUFFIXES = {".md", ".txt"}
SKIPPED_FOLDERS = {".git", ".venv", "venv", "node_modules"}
# discover-update refuses longer documents, so long files are sent in parts.
# The parts overlap, so a name on the border is whole in one of them.
PART, OVERLAP = 12_000, 200
MAX_DOCUMENTS = 80  # per call


def wanted(root: Path, file: Path) -> bool:
    return file.suffix.lower() in SUFFIXES and not SKIPPED_FOLDERS.intersection(file.relative_to(root).parts)


def update(root: Path, files: list[Path]) -> bool:
    documents = []
    for file in files:
        text = file.read_text(encoding="utf-8", errors="replace").strip()
        for start in range(0, max(len(text) - OVERLAP, bool(text)), PART - OVERLAP):
            documents.append({"path": file.relative_to(root).as_posix(), "text": text[start : start + PART]})
    for first in range(0, len(documents), MAX_DOCUMENTS):
        lines = "".join(json.dumps(document) + "\n" for document in documents[first : first + MAX_DOCUMENTS])
        command = ["redctx", "--root", str(root), "discover-update", "--input-jsonl", "-", "--model", MODEL]
        if subprocess.run(command, input=lines, encoding="ascii").returncode:
            return False
    return True


def snapshot(root: Path) -> dict[Path, int]:
    times = {}
    for file in root.rglob("*"):
        if wanted(root, file) and file.is_file():
            try:
                times[file] = file.stat().st_mtime_ns
            except OSError:
                pass  # deleted just now
    return times


def watch(root: Path) -> None:
    done = snapshot(root)
    while True:
        time.sleep(2)
        for file, changed in snapshot(root).items():
            if done.get(file) == changed:
                continue
            # What fails now is tried again in the next round.
            try:
                if update(root, [file]):
                    done[file] = changed
            except OSError as error:  # for example still being copied
                print(f"Not read yet: {error}", file=sys.stderr)


def main(root: Path, names: list[str]) -> None:
    if not shutil.which("redctx"):
        sys.exit("The redctx command was not found.")
    if names == ["--watch"]:
        watch(root)
    files = [root / name for name in dict.fromkeys(names) if name and wanted(root, root / name)]
    for file in files:
        if not file.is_file():
            print(f"Not in the folder, skipped: {file}", file=sys.stderr)
    if not update(root, [file for file in files if file.is_file()]):
        sys.exit("The redaction config was not updated. New names in these files are not hidden yet.")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), sys.argv[2:])
