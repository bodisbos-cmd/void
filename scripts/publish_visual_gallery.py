#!/usr/bin/env python3
"""Build compressed, real-UI documentation images from the isolated visual CI run."""
from __future__ import annotations

import argparse
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont, ImageOps

CAPTURES = {
    "login-desktop.jpg": "01-login-desktop.png",
    "dashboard-desktop.jpg": "02-dashboard-desktop.png",
    "users-desktop.jpg": "03-users-desktop.png",
    "create-service-desktop.jpg": "04-create-desktop.png",
    "profiles-desktop.jpg": "06-protocols-desktop.png",
    "settings-desktop.jpg": "08-settings-desktop.png",
    "dashboard-mobile.jpg": "09-dashboard-mobile.png",
    "menu-compact-320.jpg": "10-mobile-menu-compact-320.png",
    "dashboard-tablet.jpg": "13-dashboard-tablet.png",
    "android-desktop-site-salesbot.jpg": "20-android-desktop-site-980x844-salesbot.png",
    "sales-bot-desktop.jpg": "21-salesbot-desktop.png",
    "sales-bot-mobile.jpg": "22-salesbot-mobile.png",
}

def save_jpeg(source: Path, destination: Path, max_width: int = 960, crop_height: int | None = None) -> None:
    image = Image.open(source).convert("RGB")
    # The mobile sales-bot capture is a full-page image; use its first viewport in the README gallery.
    if crop_height is not None and image.height > crop_height:
        image = image.crop((0, 0, image.width, crop_height))
    if image.width > max_width:
        height = round(image.height * max_width / image.width)
        image = image.resize((max_width, height), Image.Resampling.LANCZOS)
    image.save(destination, "JPEG", quality=68, optimize=True, progressive=True)

def font(size: int, bold: bool = False):
    paths = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
    ]
    for path in paths:
        if Path(path).exists():
            return ImageFont.truetype(path, size=size)
    return ImageFont.load_default()

def make_showcase(source: Path, destination: Path) -> None:
    frame_names = [
        "02-dashboard-desktop.png",
        "03-users-desktop.png",
        "06-protocols-desktop.png",
        "21-salesbot-desktop.png",
        "09-dashboard-mobile.png",
    ]
    frames = []
    canvas_size = (560, 368)
    for name in frame_names:
        image = Image.open(source / name).convert("RGB")
        fitted = ImageOps.contain(image, (530, 333), method=Image.Resampling.LANCZOS)
        canvas = Image.new("RGB", canvas_size, (5, 5, 5))
        x = (canvas_size[0] - fitted.width) // 2
        y = (canvas_size[1] - fitted.height) // 2
        canvas.paste(fitted, (x, y))
        frames.append(canvas.quantize(colors=48, method=Image.Quantize.MEDIANCUT))
    frames[0].save(
        destination, "GIF", save_all=True, append_images=frames[1:],
        duration=[1300] * len(frames), loop=0, optimize=True, disposal=2,
    )

def make_social_preview(dashboard: Path, destination: Path) -> None:
    width, height = 1280, 640
    canvas = Image.new("RGB", (width, height))
    pixels = canvas.load()
    for x in range(width):
        for y in range(height):
            glow = max(0.0, 1.0 - (((x - 920) / 700) ** 2 + ((y - 320) / 570) ** 2) ** 0.5)
            base = int(5 + 15 * glow)
            pixels[x, y] = (base + 2, base + 1, base + 1)
    draw = ImageDraw.Draw(canvas)
    draw.text((76, 104), "VOID", font=font(96, True), fill=(245, 245, 245), stroke_width=1)
    draw.text((82, 220), "PERSIAN X-RAY SERVICE PANEL", font=font(27, True), fill=(184, 184, 184))
    draw.line((82, 282, 560, 282), fill=(92, 92, 92), width=2)
    draw.text((82, 324), "SUBSCRIPTIONS  •  MONITORING", font=font(21), fill=(220, 220, 220))
    draw.text((82, 365), "TELEGRAM STOREFRONT  •  PWA", font=font(21), fill=(220, 220, 220))
    shot = Image.open(dashboard).convert("RGB")
    shot = ImageOps.fit(shot, (620, 430), method=Image.Resampling.LANCZOS, centering=(0.52, 0.40))
    mask = Image.new("L", shot.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, shot.width - 1, shot.height - 1), radius=24, fill=255)
    x, y = 620, 105
    draw.rounded_rectangle((x - 5, y - 5, x + 625, y + 435), radius=28, fill=(26, 26, 26), outline=(88, 88, 88), width=2)
    canvas.paste(shot, (x, y), mask)
    canvas.save(destination, "JPEG", quality=78, optimize=True, progressive=True)

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)

    dashboard = args.source / "02-dashboard-desktop.png"
    if not dashboard.is_file():
        raise SystemExit("Missing real desktop dashboard screenshot; refusing to publish a blank gallery.")
    for target, source_name in CAPTURES.items():
        source = args.source / source_name
        if not source.is_file():
            raise SystemExit(f"Missing expected visual-preview capture: {source_name}")
        save_jpeg(source, args.output / target, max_width=900 if "mobile" not in target and "320" not in target else 520, crop_height=844 if target == "sales-bot-mobile.jpg" else None)

    save_jpeg(dashboard, args.output / "dashboard-desktop.jpg", max_width=900)
    make_showcase(args.source, args.output / "void-showcase.gif")
    make_social_preview(dashboard, args.output / "social-preview.jpg")
    print(f"Published {len(CAPTURES)} screenshot images, GIF and social preview into {args.output}")

if __name__ == "__main__":
    main()
