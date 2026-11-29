import gzip
from pathlib import Path

Import("env")

project_dir = Path(env["PROJECT_DIR"])
src_html = project_dir / "web" / "index.html"
out_gz = project_dir / "data" / "index.html.gz"


def build_littlefs_assets():
    if not src_html.exists():
        return
    raw = src_html.read_bytes()
    gz = gzip.compress(raw, compresslevel=9, mtime=0)
    out_gz.parent.mkdir(parents=True, exist_ok=True)
    if not out_gz.exists() or out_gz.read_bytes() != gz:
        out_gz.write_bytes(gz)
        print(f"[prepare_fs] Compressed web/index.html -> data/index.html.gz ({len(raw)} B -> {len(gz)} B)")


build_littlefs_assets()
