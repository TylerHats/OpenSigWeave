"""Non-destructive image validation, EXIF stripping, cropping, transforming, and branding conversion."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import Any, Optional

from PIL import Image, ImageOps, UnidentifiedImageError

from security import format_byte_limit, validate_image_bytes

# Guard against decompression bombs while keeping generous room for legitimate company logos.
Image.MAX_IMAGE_PIXELS = 40_000_000

_EXT_TO_PIL_FORMAT: dict[str, str] = {
    "png": "PNG",
    "jpg": "JPEG",
    "jpeg": "JPEG",
    "gif": "GIF",
    "webp": "WEBP",
}


@dataclass(frozen=True)
class ProcessedImage:
    """Result of validating and sanitizing an uploaded image."""

    ext: str
    mime_type: str
    active_bytes: bytes
    original_bytes: bytes
    width: int
    height: int
    is_animated: bool


def _flatten_alpha_white(img: Image.Image) -> Image.Image:
    """Composite alpha images onto pure white background for formats without alpha (e.g., JPEG)."""
    if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
        rgba = img.convert("RGBA")
        bg = Image.new("RGB", rgba.size, (255, 255, 255))
        bg.paste(rgba, mask=rgba.split()[3])
        return bg
    if img.mode != "RGB":
        return img.convert("RGB")
    return img


def _encode_image(img: Image.Image, ext: str) -> bytes:
    """Serialize Pillow Image cleanly in target format without EXIF or metadata."""
    pil_fmt = _EXT_TO_PIL_FORMAT.get(ext.lower())
    if not pil_fmt:
        raise ValueError(f"Unsupported image extension: {ext}")

    working = img
    if pil_fmt == "JPEG":
        working = _flatten_alpha_white(working)
    elif pil_fmt in {"PNG", "WEBP"}:
        if working.mode == "P":
            working = working.convert("RGBA" if "transparency" in working.info else "RGB")
        elif working.mode not in {"RGB", "RGBA", "L", "LA"}:
            working = working.convert("RGBA")
    elif pil_fmt == "GIF":
        if working.mode not in {"P", "RGB", "L"}:
            working = working.convert("RGBA").convert("P", palette=Image.Palette.ADAPTIVE)

    buf = BytesIO()
    if pil_fmt == "JPEG":
        working.save(buf, format="JPEG", quality=92, optimize=True)
    elif pil_fmt == "PNG":
        working.save(buf, format="PNG", optimize=True)
    elif pil_fmt == "WEBP":
        working.save(buf, format="WEBP", quality=90)
    else:
        working.save(buf, format="GIF")
    return buf.getvalue()


def _verify_and_open(raw_bytes: bytes) -> Image.Image:
    """Verify binary payload is a valid decodable image and return an open Image object."""
    try:
        with Image.open(BytesIO(raw_bytes)) as probe:
            probe.verify()
        img = Image.open(BytesIO(raw_bytes))
        img.load()
        return img
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError) as exc:
        raise ValueError("Uploaded file is corrupted or not a valid image.") from exc


def process_uploaded_image(raw_bytes: bytes, max_bytes: int) -> ProcessedImage:
    """Validate uploaded image bytes, strip EXIF/metadata, and return sanitized bytes and dimensions."""
    ext, mime_type = validate_image_bytes(raw_bytes, max_bytes)
    img = _verify_and_open(raw_bytes)
    try:
        n_frames = int(getattr(img, "n_frames", 1) or 1)
        is_animated = bool(getattr(img, "is_animated", False) and n_frames > 1)
        if is_animated and ext == "gif":
            width, height = img.size
            return ProcessedImage(
                ext=ext,
                mime_type=mime_type,
                active_bytes=raw_bytes,
                original_bytes=raw_bytes,
                width=int(width),
                height=int(height),
                is_animated=True,
            )

        transposed = ImageOps.exif_transpose(img)
        clean_bytes = _encode_image(transposed, ext)
        width, height = transposed.size
        return ProcessedImage(
            ext=ext,
            mime_type=mime_type,
            active_bytes=clean_bytes,
            original_bytes=clean_bytes,
            width=int(width),
            height=int(height),
            is_animated=False,
        )
    finally:
        img.close()


def atomic_write_bytes(dest_path: Path, data: bytes, *, mode: int = 0o644) -> None:
    """Atomically write bytes to destination path inside dest_path.parent with explicit file mode."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(dest_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dest_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def validate_edit_params(params: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize non-destructive image edit parameters."""
    if not isinstance(params, dict):
        raise ValueError("Edit parameters must be an object.")

    try:
        rotate = int(params.get("rotate", 0) or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid rotation angle.") from exc
    if rotate not in {0, 90, 180, 270}:
        raise ValueError("Rotation angle must be one of 0, 90, 180, or 270.")

    flip_h = bool(params.get("flip_h", False))
    flip_v = bool(params.get("flip_v", False))

    crop_clean: Optional[dict[str, int]] = None
    raw_crop = params.get("crop")
    if raw_crop is not None:
        if not isinstance(raw_crop, dict):
            raise ValueError("Crop rectangle must be an object.")
        try:
            cx = int(round(float(raw_crop["x"])))
            cy = int(round(float(raw_crop["y"])))
            cw = int(round(float(raw_crop["w"])))
            ch = int(round(float(raw_crop["h"])))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("Crop rectangle requires numeric x, y, w, and h.") from exc
        if cx < 0 or cy < 0 or cw < 8 or ch < 8:
            raise ValueError("Crop region must be non-negative and at least 8x8 pixels.")
        crop_clean = {"x": cx, "y": cy, "w": cw, "h": ch}

    resize_w: Optional[int] = None
    resize_h: Optional[int] = None
    if params.get("resize_w") is not None and params.get("resize_w") != "":
        try:
            resize_w = int(params["resize_w"])
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid resize width.") from exc
        if resize_w < 16 or resize_w > 4096:
            raise ValueError("Resize width must be between 16 and 4096 pixels.")

    if params.get("resize_h") is not None and params.get("resize_h") != "":
        try:
            resize_h = int(params["resize_h"])
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid resize height.") from exc
        if resize_h < 16 or resize_h > 4096:
            raise ValueError("Resize height must be between 16 and 4096 pixels.")

    return {
        "rotate": rotate,
        "flip_h": flip_h,
        "flip_v": flip_v,
        "crop": crop_clean,
        "resize_w": resize_w,
        "resize_h": resize_h,
    }


def render_image_edits(
    original_path: Path,
    ext: str,
    params: dict[str, Any],
) -> tuple[int, int, bytes, dict[str, Any]]:
    """Render non-destructive crop/rotate/flip/resize from immutable original image into bytes."""
    clean_params = validate_edit_params(params)
    raw_bytes = original_path.read_bytes()
    img = _verify_and_open(raw_bytes)
    try:
        n_frames = int(getattr(img, "n_frames", 1) or 1)
        if bool(getattr(img, "is_animated", False) and n_frames > 1):
            raise ValueError("Animated GIFs cannot be cropped or transformed without losing animation.")
        working = ImageOps.exif_transpose(img)

        rotate = clean_params["rotate"]
        if rotate == 90:
            working = working.transpose(Image.Transpose.ROTATE_270)
        elif rotate == 180:
            working = working.transpose(Image.Transpose.ROTATE_180)
        elif rotate == 270:
            working = working.transpose(Image.Transpose.ROTATE_90)

        if clean_params["flip_h"]:
            working = working.transpose(Image.Transpose.FLIP_LEFT_RIGHT)
        if clean_params["flip_v"]:
            working = working.transpose(Image.Transpose.FLIP_TOP_BOTTOM)

        trans_w, trans_h = working.size
        crop = clean_params["crop"]
        if crop is not None:
            cx = min(crop["x"], max(0, trans_w - 8))
            cy = min(crop["y"], max(0, trans_h - 8))
            cw = min(crop["w"], trans_w - cx)
            ch = min(crop["h"], trans_h - cy)
            if cw < 8 or ch < 8:
                raise ValueError("Crop region exceeds transformed image bounds.")
            clean_params["crop"] = {"x": cx, "y": cy, "w": cw, "h": ch}
            working = working.crop((cx, cy, cx + cw, cy + ch))

        cur_w, cur_h = working.size
        rw = clean_params["resize_w"]
        rh = clean_params["resize_h"]
        if rw is not None or rh is not None:
            if rw is not None and rh is None:
                rh = max(16, min(4096, round(cur_h * (rw / max(cur_w, 1)))))
            elif rh is not None and rw is None:
                rw = max(16, min(4096, round(cur_w * (rh / max(cur_h, 1)))))
            assert rw is not None and rh is not None
            clean_params["resize_w"] = rw
            clean_params["resize_h"] = rh
            working = working.resize((rw, rh), Image.Resampling.LANCZOS)

        out_w, out_h = working.size
        out_bytes = _encode_image(working, ext)
    finally:
        img.close()

    return int(out_w), int(out_h), out_bytes, clean_params


def apply_image_edits(
    original_path: Path,
    output_path: Path,
    ext: str,
    params: dict[str, Any],
) -> tuple[int, int, int, dict[str, Any]]:
    """Apply non-destructive crop/rotate/flip/resize from immutable original image onto active asset file."""
    out_w, out_h, out_bytes, clean_params = render_image_edits(original_path, ext, params)
    atomic_write_bytes(output_path, out_bytes)
    return out_w, out_h, len(out_bytes), clean_params


def convert_branding_logo(raw_bytes: bytes, max_bytes: int) -> bytes:
    """Validate uploaded branding logo (PNG/JPEG/GIF/WebP), strip EXIF, and encode cleanly as PNG."""
    validate_image_bytes(raw_bytes, max_bytes)
    img = _verify_and_open(raw_bytes)
    try:
        n_frames = int(getattr(img, "n_frames", 1) or 1)
        if bool(getattr(img, "is_animated", False) and n_frames > 1):
            raise ValueError("Animated GIFs cannot be cropped or transformed without losing animation.")
        working = ImageOps.exif_transpose(img)
        if max(working.size) > 1600:
            working = working.copy()
            working.thumbnail((1600, 1600), Image.Resampling.LANCZOS)
        return _encode_image(working, "png")
    finally:
        img.close()


def convert_branding_favicon(raw_bytes: bytes, max_bytes: int) -> bytes:
    """Validate uploaded favicon (.ico or raster image), strip metadata, and encode as clean .ico."""
    if not raw_bytes:
        raise ValueError("Uploaded file is empty.")
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"Uploaded file exceeds maximum allowed size of {format_byte_limit(max_bytes)}.")

    head_lower = raw_bytes[:512].lstrip().lower()
    if b"<svg" in head_lower or b"<?xml" in head_lower or b"<html" in head_lower or b"<!doctype" in head_lower:
        raise ValueError("SVG and HTML files are not permitted for branding assets.")

    if not raw_bytes.startswith(b"\x00\x00\x01\x00"):
        validate_image_bytes(raw_bytes, max_bytes)

    img = _verify_and_open(raw_bytes)
    try:
        n_frames = int(getattr(img, "n_frames", 1) or 1)
        if bool(getattr(img, "is_animated", False) and n_frames > 1):
            raise ValueError("Animated GIFs cannot be cropped or transformed without losing animation.")
        working = ImageOps.exif_transpose(img).convert("RGBA")
        side = max(working.size)
        if working.size[0] != working.size[1]:
            square = Image.new("RGBA", (side, side), (0, 0, 0, 0))
            offset = ((side - working.size[0]) // 2, (side - working.size[1]) // 2)
            square.paste(working, offset)
            working = square
        buf = BytesIO()
        working.save(buf, format="ICO", sizes=[(16, 16), (32, 32), (48, 48)])
        return buf.getvalue()
    finally:
        img.close()
