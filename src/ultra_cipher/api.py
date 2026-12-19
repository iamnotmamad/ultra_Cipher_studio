"""REST API (FastAPI): stateless encryption endpoints.

The server never stores keys or plaintext. Authentication is optional:
set ``ULTRA_CIPHER_API_TOKEN`` and clients must send it as ``X-API-Key``
(leave unset only for local/trusted use). Run: ``ultra-cipher serve``.
"""

from __future__ import annotations

import base64
import os
import tempfile
from pathlib import Path

from . import __version__
from .errors import UltraCipherError
from .service import CipherService

MAX_FILE_BYTES = int(os.environ.get("ULTRA_CIPHER_MAX_FILE_BYTES", str(10 * 1024 * 1024)))

try:  # request models must live at module level for FastAPI to resolve them
    from pydantic import BaseModel, Field

    class TextRequest(BaseModel):
        text: str
        key: str = Field(..., min_length=1)
        password: str = ""

    class TextResponse(BaseModel):
        result: str

    class FileRequest(BaseModel):
        filename: str = "file"
        content_b64: str
        key: str = Field(..., min_length=1)
        password: str = ""

    class FileResponse(BaseModel):
        filename: str
        content_b64: str

    class KeyRequest(BaseModel):
        charset: str = "ascii"
        length: int = Field(default=1000, ge=16, le=100_000)

except ImportError:  # pragma: no cover - core/CLI installs don't need pydantic
    TextRequest = TextResponse = FileRequest = FileResponse = KeyRequest = None  # type: ignore


def create_app():
    try:
        from fastapi import Depends, FastAPI, Header, HTTPException
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("FastAPI is not installed. Run: pip install 'ultra-cipher-pro[api]'") from exc

    service = CipherService()
    app = FastAPI(title="Ultra Cipher Pro API", version=__version__,
                  description="Stateless AES-256-GCM encryption. Keys are never stored or logged.")

    def require_auth(x_api_key: str | None = Header(default=None)):
        token = os.environ.get("ULTRA_CIPHER_API_TOKEN")
        if token and x_api_key != token:
            raise HTTPException(401, "Invalid or missing X-API-Key")

    def _decode(content_b64: str) -> bytes:
        try:
            data = base64.b64decode(content_b64, validate=True)
        except Exception:
            raise HTTPException(400, "content_b64 is not valid base64")
        if len(data) > MAX_FILE_BYTES:
            raise HTTPException(413, f"File exceeds the {MAX_FILE_BYTES}-byte limit")
        return data

    def _file_op(req: FileRequest, mode: str) -> FileResponse:
        data = _decode(req.content_b64)
        try:
            with tempfile.TemporaryDirectory() as td:
                src = Path(td) / "in.bin"
                dst = Path(td) / "out.bin"
                src.write_bytes(data)
                if mode == "encrypt":
                    service.encrypt_file(src, dst, req.key, req.password)
                    name = req.filename + ".enc"
                else:
                    service.decrypt_file(src, dst, req.key, req.password)
                    name = req.filename[:-4] if req.filename.lower().endswith(".enc") else req.filename
                return FileResponse(filename=name,
                                    content_b64=base64.b64encode(dst.read_bytes()).decode())
        except UltraCipherError as exc:
            raise HTTPException(400, str(exc))

    @app.get("/health")
    def health():
        return {"status": "ok", "version": __version__}

    @app.get("/")
    def root():
        return {"name": "Ultra Cipher Pro API", "version": __version__,
                "endpoints": ["/health", "/v1/text/encrypt", "/v1/text/decrypt",
                              "/v1/files/encrypt", "/v1/files/decrypt", "/v1/keys/generate"]}

    @app.post("/v1/text/encrypt", response_model=TextResponse, dependencies=[Depends(require_auth)])
    def text_encrypt(req: TextRequest):
        try:
            return TextResponse(result=service.encrypt_text(req.text, req.key, req.password))
        except UltraCipherError as exc:
            raise HTTPException(400, str(exc))

    @app.post("/v1/text/decrypt", response_model=TextResponse, dependencies=[Depends(require_auth)])
    def text_decrypt(req: TextRequest):
        try:
            return TextResponse(result=service.decrypt_text(req.text, req.key, req.password))
        except UltraCipherError as exc:
            raise HTTPException(400, str(exc))

    @app.post("/v1/files/encrypt", response_model=FileResponse, dependencies=[Depends(require_auth)])
    def file_encrypt(req: FileRequest):
        return _file_op(req, "encrypt")

    @app.post("/v1/files/decrypt", response_model=FileResponse, dependencies=[Depends(require_auth)])
    def file_decrypt(req: FileRequest):
        return _file_op(req, "decrypt")

    @app.post("/v1/keys/generate", dependencies=[Depends(require_auth)])
    def key_generate(req: KeyRequest):
        try:
            key = service.generate_key(req.charset, req.length)
        except UltraCipherError as exc:
            raise HTTPException(400, str(exc))
        return {"key": key, "info": service.key_info(key)}

    return app


def run_server(host: str = "127.0.0.1", port: int = 8000) -> None:  # pragma: no cover
    import uvicorn
    uvicorn.run(create_app(), host=host, port=port)


app = None  # lazy: `uvicorn ultra_cipher.api:create_app --factory` also works
