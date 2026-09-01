"""
User avatar storage on Amazon S3 with Pillow processing.

An uploaded (or Google-provided) image is validated, normalized and re-encoded
before it ever touches storage: we decode it with Pillow (rejecting non-images),
apply EXIF orientation then drop EXIF metadata (privacy — photos can carry GPS),
center-crop to a square, resize, and re-encode to WebP. The re-encode also
neutralizes any malicious payload hidden in the original bytes.

Objects are keyed by the stable user_id (so avatars survive username changes) and
versioned per upload (so a replaced avatar is a brand-new URL — no stale CDN
cache). Credentials come from the boto3 default chain, i.e. the IAM role on the
EC2/ECS task in production. No keys live in the app.

Env:
    AVATAR_S3_BUCKET     private bucket name (required for any avatar op)
    AVATAR_S3_REGION     AWS region (default us-east-1)
    AVATAR_CDN_BASE_URL  CloudFront base URL; falls back to the S3 URL if unset
"""

from __future__ import annotations

import io
import os
import uuid
from typing import Optional

import boto3
import requests
from PIL import Image, ImageOps

AVATAR_SIZE = 400  # square edge in px
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
_PREFIX = "avatars"

_client_singleton = None


def _bucket() -> str:
    name = os.getenv("AVATAR_S3_BUCKET", "").strip()
    if not name:
        raise RuntimeError("Missing AVATAR_S3_BUCKET.")
    return name


def _region() -> str:
    return os.getenv("AVATAR_S3_REGION", "us-east-1").strip() or "us-east-1"


def _cdn_base() -> str:
    base = os.getenv("AVATAR_CDN_BASE_URL", "").strip()
    if base:
        return base.rstrip("/")
    return f"https://{_bucket()}.s3.{_region()}.amazonaws.com"


def _client():
    global _client_singleton
    if _client_singleton is None:
        _client_singleton = boto3.client("s3", region_name=_region())
    return _client_singleton


def _process(raw: bytes) -> bytes:
    """Validate and normalize image bytes into a square WebP. Raises ValueError
    (user-facing) if the input isn't a usable image."""
    if not raw:
        raise ValueError("No image was provided.")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise ValueError("Image is too large (max 5 MB).")

    try:
        image = Image.open(io.BytesIO(raw))
        image.load()
    except Exception:
        raise ValueError("That file does not look like a valid image.")

    # Apply orientation, then re-encoding drops all EXIF (incl. GPS).
    image = ImageOps.exif_transpose(image)

    has_alpha = "A" in image.getbands()
    image = image.convert("RGBA" if has_alpha else "RGB")

    # Cover-crop to a centered square at the target size.
    image = ImageOps.fit(image, (AVATAR_SIZE, AVATAR_SIZE), method=Image.LANCZOS)

    out = io.BytesIO()
    image.save(out, format="WEBP", quality=82, method=6)
    return out.getvalue()


def process_avatar_bytes(raw: bytes) -> bytes:
    """Public wrapper around the image pipeline: validate arbitrary upload bytes
    and return a sanitized square WebP. Used by callers that store the result
    somewhere other than S3 (e.g. agent pictures on the user's Drive). Raises
    ValueError (user-facing) if the input isn't a usable image."""
    return _process(raw)


def _delete_prefix(prefix: str, *, keep_key: Optional[str] = None) -> None:
    """Delete every object under <prefix>, optionally keeping one."""
    paginator = _client().get_paginator("list_objects_v2")
    to_delete = []
    for page in paginator.paginate(Bucket=_bucket(), Prefix=prefix):
        for obj in page.get("Contents", []) or []:
            if keep_key is not None and obj["Key"] == keep_key:
                continue
            to_delete.append({"Key": obj["Key"]})
    for i in range(0, len(to_delete), 1000):
        _client().delete_objects(
            Bucket=_bucket(),
            Delete={"Objects": to_delete[i : i + 1000], "Quiet": True},
        )


def _store(folder: str, raw: bytes) -> str:
    """Process image bytes and store them under <folder>/, replacing any prior
    objects in that folder. Returns the public CDN URL of the new object."""
    data = _process(raw)
    key = f"{folder}/{uuid.uuid4().hex}.webp"

    _client().put_object(
        Bucket=_bucket(),
        Key=key,
        Body=data,
        ContentType="image/webp",
        CacheControl="public, max-age=31536000, immutable",
    )

    # Remove any previous objects in this folder (new key = fresh URL, no stale CDN).
    try:
        _delete_prefix(f"{folder}/", keep_key=key)
    except Exception:
        pass

    return f"{_cdn_base()}/{key}"


def upload_avatar(user_id: str, raw: bytes) -> str:
    """Process and store an avatar for user_id. Returns the public CDN URL.

    The object is versioned, and older versions for this user are cleaned up."""
    user_id = (user_id or "").strip()
    if not user_id:
        raise ValueError("Missing user id.")
    return _store(f"{_PREFIX}/{user_id}", raw)


def delete_avatar(user_id: str) -> None:
    """Remove all stored avatar objects for a user (best-effort)."""
    user_id = (user_id or "").strip()
    if not user_id:
        return
    try:
        _delete_prefix(f"{_PREFIX}/{user_id}/")
    except Exception:
        pass


def store_from_url(user_id: str, image_url: str) -> Optional[str]:
    """Download an external image (e.g. a Google profile picture), process and
    store it. Returns the CDN URL, or None on any failure (never raises, so it
    can't break sign-in)."""
    user_id = (user_id or "").strip()
    image_url = (image_url or "").strip()
    if not user_id or not image_url:
        return None
    try:
        response = requests.get(image_url, timeout=15)
        response.raise_for_status()
        return upload_avatar(user_id, response.content)
    except Exception:
        return None
