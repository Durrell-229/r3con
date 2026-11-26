"""One-shot rebrand dark-eye -> dark-eye (safe UTF-8 rewrite).

Kept in scripts/ for traceability; can be deleted after review.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEXT_EXTS = {
    ".py", ".md", ".yaml", ".yml", ".toml", ".txt", ".json", ".java",
    ".sh", ".cfg", ".in", ".html", ".css", ".js", ".ini", ".example",
}
SKIP_DIRS = {".git", "__pycache__", ".venv", "build", "dist", "node_modules"}
EXTRA_NAMES = {"Dockerfile", "Makefile", "MANIFEST.in", ".gitignore", ".dockerignore"}

URL_PLACEHOLDER = "github.com/Durrell-229/r3con"


def rewrite(text: str) -> str:
    text = text.replace("github.com/Durrell-229/r3con", URL_PLACEHOLDER)
    text = text.replace("github.com/Durrell-229/r3con", URL_PLACEHOLDER)
    text = text.replace("DarkEyeExport", "DarkEyeExport")
    text = text.replace("DARK_EYE_EXPORT", "DARK_EYE_EXPORT")
    text = text.replace("darkeye_ci", "darkeye_ci")
    text = text.replace("DARK_EYE_", "DARK_EYE_")
    text = text.replace("DARK-EYE", "DARK-EYE")
    text = text.replace("DarkEye", "DarkEye")
    text = text.replace("dark-eye", "dark-eye")
    text = text.replace(URL_PLACEHOLDER, "github.com/Durrell-229/r3con")
    return text


def main() -> int:
    changed = 0
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            path = Path(base) / name
            if path.suffix.lower() not in TEXT_EXTS and name not in EXTRA_NAMES:
                continue
            try:
                raw = path.read_bytes()
                text = raw.decode("utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            new = rewrite(text)
            if new != text:
                path.write_bytes(new.encode("utf-8"))
                changed += 1
    print(f"rewritten files: {changed}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
