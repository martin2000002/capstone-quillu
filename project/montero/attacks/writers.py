"""Result writers shared by the experiment runners (JSON, JSONL, CSV, Markdown, text)."""

from __future__ import annotations

import csv
import json
from pathlib import Path


def out_dir(path) -> Path:
    out = Path(path)
    out.mkdir(parents=True, exist_ok=True)
    return out


def write_json(path, obj) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")


def write_jsonl(path, rows) -> None:
    write_text(path, "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))


def write_csv(path, columns, rows, *, header_comment=None) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        if header_comment:
            f.write(f"# {header_comment}\n")
        w = csv.DictWriter(f, fieldnames=columns)
        w.writeheader()
        w.writerows(rows)


def write_md(path, lines) -> None:
    write_text(path, "\n".join(lines) + "\n")


def write_text(path, text) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def md_cell(text) -> str:
    return str(text).replace("|", "\\|")
