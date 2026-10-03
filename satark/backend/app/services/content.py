from __future__ import annotations
import io, re
from PIL import Image, ImageOps
import numpy as np

MAX_UPLOAD=8*1024*1024
ALLOWED_IMAGES={"image/png","image/jpeg","image/webp"}
_ocr=None

def validate_image(data: bytes, content_type: str):
    if not data: raise ValueError("The image is empty.")
    if len(data)>MAX_UPLOAD: raise ValueError("Image is larger than the 8 MB limit.")
    if content_type not in ALLOWED_IMAGES: raise ValueError("Use PNG, JPG or WEBP images only.")
    try:
        im=Image.open(io.BytesIO(data))
        expected={"image/png":"PNG","image/jpeg":"JPEG","image/webp":"WEBP"}[content_type]
        if im.format != expected: raise ValueError("Image type does not match its contents.")
        if im.width*im.height>32_000_000: raise ValueError("Image dimensions are too large to process safely.")
        im.verify()
    except ValueError: raise
    except Exception as exc: raise ValueError("We couldn't read this image. Try a clearer PNG, JPG or WEBP.") from exc

def extract_image_text(data: bytes) -> str:
    global _ocr
    if _ocr is None:
        from rapidocr_onnxruntime import RapidOCR
        _ocr=RapidOCR()
    image=ImageOps.exif_transpose(Image.open(io.BytesIO(data))).convert("RGB")
    result,_=_ocr(np.asarray(image))
    if not result: return ""
    lines=[str(item[1]).strip() for item in result if len(item)>1 and str(item[1]).strip()]
    return "\n".join(lines)[:12000]

def extract_document(filename: str, content_type: str, data: bytes) -> str:
    if not data: raise ValueError("The document is empty.")
    if len(data)>MAX_UPLOAD: raise ValueError("Document is larger than the 8 MB limit.")
    suffix=filename.lower().rsplit(".",1)[-1] if "." in filename else ""
    if suffix=="txt" and content_type in {"text/plain","application/octet-stream"}:
        return data.decode("utf-8-sig",errors="replace")[:12000]
    if suffix=="pdf" and content_type in {"application/pdf","application/octet-stream"}:
        if not data.startswith(b"%PDF-"): raise ValueError("This file does not look like a valid PDF.")
        from pypdf import PdfReader
        reader=PdfReader(io.BytesIO(data),strict=False)
        if len(reader.pages)>40: raise ValueError("PDFs are limited to 40 pages in this prototype.")
        return "\n".join((page.extract_text() or "") for page in reader.pages)[:12000]
    raise ValueError("Supported documents are text (.txt) and text-based PDF files.")
