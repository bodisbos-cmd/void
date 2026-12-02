#!/usr/bin/env python3
"""Render the Nginx config with the persistent Railway volume's include path."""
import os
from pathlib import Path

MARKER = "__VOID_INBOUNDS_INCLUDE__"


def render(template_path: Path, output_path: Path, data_dir: Path) -> None:
    data_dir = data_dir.expanduser().resolve()
    include_path = data_dir / "inbounds.inc"
    include_value = str(include_path)
    if any(char in include_value for char in ('"', "\n", "\r", "$")):
        raise ValueError("DATA_DIR contains characters unsafe for an Nginx include path")

    template = template_path.read_text(encoding="utf-8")
    if template.count(MARKER) != 1:
        raise ValueError(f"Nginx template must contain exactly one {MARKER} marker")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = output_path.with_name(output_path.name + ".tmp")
    temporary.write_text(
        template.replace(MARKER, include_value),
        encoding="utf-8",
    )
    temporary.replace(output_path)


def main() -> None:
    data_dir = Path(
        os.getenv("DATA_DIR") or os.getenv("RAILWAY_VOLUME_MOUNT_PATH") or "/data"
    )
    template_path = Path(
        os.getenv("NGINX_CONFIG_TEMPLATE", "/etc/nginx/conf.d/default.conf.template")
    )
    output_path = Path(
        os.getenv("NGINX_CONFIG_OUTPUT", "/etc/nginx/conf.d/default.conf")
    )
    try:
        render(template_path, output_path, data_dir)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"[nginx-config] ERROR: {exc}") from exc


if __name__ == "__main__":
    main()
