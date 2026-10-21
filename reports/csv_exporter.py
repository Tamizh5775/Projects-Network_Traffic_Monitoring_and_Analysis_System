"""UTF-8 CSV export helpers that do not silently overwrite files."""
import csv
from pathlib import Path
from typing import Iterable, Mapping


def export_rows(rows: Iterable[Mapping], output_path: str | Path, fields: list[str] | None = None) -> Path:
    path = Path(output_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise FileExistsError(f"Report already exists: {path}")
    iterator = iter(rows)
    try:
        first = next(iterator)
    except StopIteration:
        first = None
    field_names = list(first.keys()) if first is not None else (fields or [])
    try:
        with path.open("x", newline="", encoding="utf-8") as target:
            writer = csv.DictWriter(target, fieldnames=field_names)
            writer.writeheader()
            if first is not None:
                writer.writerow(first)
                writer.writerows(iterator)
    except OSError as exc:
        raise OSError(f"Could not write report to {path}: {exc}") from exc
    return path
