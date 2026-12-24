"""Build web/public/vantage-guard-mv3.zip from clients/extension (same input gives the same bytes)."""

from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "clients" / "extension"
TARGET = ROOT / "web" / "public" / "vantage-guard-mv3.zip"
JUNK = {".ds_store", "thumbs.db", "desktop.ini"}


def main() -> None:
    files = sorted(
        path.relative_to(SOURCE).as_posix()
        for path in SOURCE.rglob("*")
        if path.is_file() and path.name.lower() not in JUNK and "__pycache__" not in path.parts
    )
    with zipfile.ZipFile(TARGET, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in files:
            entry = zipfile.ZipInfo(name, date_time=(2026, 12, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o644 << 16
            archive.writestr(entry, (SOURCE / name).read_bytes())
    print(f"{TARGET.relative_to(ROOT)}: {len(files)} files")


if __name__ == "__main__":
    main()
