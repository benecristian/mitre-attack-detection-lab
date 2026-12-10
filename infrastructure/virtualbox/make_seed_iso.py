"""Build an ISO9660 image with Joliet and Rock Ridge extensions.

Supports two modes:
  1. cloud-init NoCloud seed ISO (``--user-data``, ``--meta-data``,
     ``--network-config``) with volume label ``cidata``.
  2. Arbitrary directory ISO (``--from-dir`` and ``--label``), used to stage
     ``autounattend.xml`` and Windows telemetry scripts onto ``win-setup.iso``.

Reference: https://cloudinit.readthedocs.io/en/latest/reference/datasources/nocloud.html
"""

from __future__ import annotations

import argparse
import io
import logging
import sys
from pathlib import Path

try:
    import pycdlib
except ImportError:  # pragma: no cover - environment problem, not logic
    sys.exit("pycdlib is not installed. Run: .venv\\Scripts\\pip install -r requirements-dev.txt")

LOG = logging.getLogger("make_seed_iso")


def _iso9660_name(name: str, seen: set[str]) -> str:
    """Return a unique ISO9660 8.3 uppercase path (Joliet holds real names)."""
    p = Path(name)
    stem = "".join(c if c.isalnum() else "_" for c in p.stem.upper())[:6] or "FILE"
    ext = "".join(c if c.isalnum() else "_" for c in p.suffix.lstrip(".").upper())[:3]
    idx = 0
    while True:
        suffix = f"_{idx}" if idx else ""
        base = f"{stem[:8 - len(suffix)]}{suffix}"
        candidate = f"/{base}.{ext};1" if ext else f"/{base}.;1"
        if candidate not in seen:
            seen.add(candidate)
            return candidate
        idx += 1


def build_seed_iso(out: Path, files: dict[str, Path], vol_ident: str = "cidata") -> None:
    """Write an ISO9660 image with Joliet and Rock Ridge extensions."""
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident=vol_ident[:32])
    seen: set[str] = set()
    try:
        for name, src in files.items():
            if not src.is_file():
                raise FileNotFoundError(src)
            data = src.read_bytes()
            iso9660_name = _iso9660_name(name, seen)
            iso.add_fp(
                io.BytesIO(data),
                len(data),
                iso9660_name,
                rr_name=name,
                joliet_path="/" + name,
            )
            LOG.info("added %s (%d bytes)", name, len(data))
        out.parent.mkdir(parents=True, exist_ok=True)
        iso.write(str(out))
    finally:
        iso.close()
    LOG.info("wrote %s (label=%s)", out, vol_ident)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--label", default="cidata")
    parser.add_argument("--from-dir", type=Path, help="Include all top-level files from directory")
    parser.add_argument("--user-data", type=Path)
    parser.add_argument("--meta-data", type=Path)
    parser.add_argument("--network-config", type=Path)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")

    files: dict[str, Path] = {}
    if args.from_dir:
        for p in sorted(args.from_dir.iterdir()):
            if p.is_file():
                files[p.name] = p
    else:
        if not args.user_data or not args.meta_data:
            parser.error("Provide either --from-dir or both --user-data and --meta-data")
        files["user-data"] = args.user_data
        files["meta-data"] = args.meta_data
        if args.network_config:
            files["network-config"] = args.network_config

    try:
        build_seed_iso(args.out, files, vol_ident=args.label)
    except (OSError, pycdlib.pycdlibexception.PyCdlibException) as exc:
        LOG.error("failed to build ISO: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
