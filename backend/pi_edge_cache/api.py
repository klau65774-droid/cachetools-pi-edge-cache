"""FastAPI application with strict bounded ASGI body guard, RFC-8259 JSON parser, CORS, and locked 8 routes."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Coroutine, Mapping
from functools import partial
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import __version__
from .api_models import (
    BenchmarksResponse,
    CustomInspectRequest,
    ErrorResponse,
    HealthResponse,
    InspectResponse,
    LabSimulateRequest,
    LabSimulateResponse,
    MetaResponse,
    PresetInspectRequest,
    PresetListResponse,
    SecurityAuditRequest,
    SecurityAuditResponse,
)
from .config import PiCacheSettings, get_settings
from .errors import EdgeCacheError, PayloadValidationError
from .security import parse_json_document
from .service import EdgeCacheWorkbenchService

_LOGGER = logging.getLogger(__name__)
_REQUEST_ID_HEADER = {"X-Request-Id": {"schema": {"type": "string", "pattern": "^[a-f0-9]{16}$"}}}


def _error_schema(description: str) -> dict[str, Any]:
    return {"model": ErrorResponse, "description": description, "headers": _REQUEST_ID_HEADER}


def _error_response(
    status: int, code: str, message: str, request_id: str, *, headers: Mapping[str, str] | None = None
) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"error": {"code": code, "message": message, "request_id": request_id}},
        headers=headers,
    )


def _req_id_from(request: Request) -> str:
    return str(request.state.request_id)


class _StrictJSONRequest(Request):
    async def json(self) -> Any:
        if not hasattr(self, "_json"):
            try:
                raw = await self.body()
                self._json = parse_json_document(raw.decode("utf-8"), max_bytes=len(raw))
            except UnicodeDecodeError as exc:
                raise HTTPException(400) from exc
            except PayloadValidationError as exc:
                raise HTTPException(422) from exc
        return self._json


class _StrictJSONRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handle = super().get_route_handler()

        async def handle_strict_json(request: Request) -> Response:
            return await handle(_StrictJSONRequest(request.scope, request.receive))

        return handle_strict_json


class BoundedBodyAndRequestIdMiddleware:
    """Admit bounded HTTP requests before dispatch and attach X-Request-Id."""

    def __init__(self, app: ASGIApp, *, max_request_bytes: int, cors_origins: list[str]) -> None:
        self.app = app
        self.max_request_bytes = max_request_bytes
        self.cors = CORSMiddleware(
            app,
            allow_origins=cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type", "X-Request-Id"],
            expose_headers=["X-Request-Id"],
        )

    def _body_too_large(self) -> PayloadValidationError:
        return PayloadValidationError(
            f"Request body exceeds maximum allowed size ({self.max_request_bytes} bytes)",
            code="PAYLOAD_TOO_LARGE",
            status_code=413,
        )

    def _content_length(self, headers: Headers, http_version: str) -> int | None:
        lengths = headers.getlist("content-length")
        encodings = headers.getlist("transfer-encoding")
        if encodings and (
            http_version != "1.1"
            or lengths
            or len(encodings) != 1
            or encodings[0].strip(" \t").lower() != "chunked"
        ):
            raise PayloadValidationError("Invalid request body framing", code="INVALID_CONTENT_LENGTH")
        if not lengths:
            return None
        value = lengths[0].encode("latin-1").strip(b" \t")
        if len(lengths) != 1 or not value.isdigit():
            raise PayloadValidationError("Malformed Content-Length header", code="INVALID_CONTENT_LENGTH")
        digits = value.lstrip(b"0") or b"0"
        if len(digits) > len(str(self.max_request_bytes)) or int(digits) > self.max_request_bytes:
            raise self._body_too_large()
        return int(digits)

    async def _bounded_receive(self, receive: Receive, declared: int | None) -> Receive | None:
        body = bytearray()
        while True:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return None
            chunk = msg.get("body", b"")
            if len(chunk) > self.max_request_bytes - len(body):
                raise self._body_too_large()
            if declared is not None and len(chunk) > declared - len(body):
                raise PayloadValidationError("Content-Length does not match the body", code="INVALID_CONTENT_LENGTH")
            body.extend(chunk)
            if not msg.get("more_body", False):
                break

        if declared is not None and len(body) != declared:
            raise PayloadValidationError("Content-Length does not match the body", code="INVALID_CONTENT_LENGTH")

        full_body = bytes(body)
        sent = False

        async def replay_receive() -> Message:
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": full_body, "more_body": False}

        return replay_receive

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = uuid.uuid4().hex[:16]
        scope.setdefault("state", {})["request_id"] = request_id
        headers = Headers(raw=[(name.lower(), value) for name, value in scope["headers"]])
        started = False

        async def send_with_id(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                message = {**message, "headers": list(message.get("headers", []))}
                MutableHeaders(scope=message)["X-Request-Id"] = request_id
            await send(message)

        try:
            admitted = await self._bounded_receive(receive, self._content_length(headers, scope["http_version"]))
            if admitted is None:
                return
            if scope["method"] == "OPTIONS" and "origin" in headers and "access-control-request-method" in headers:
                response = self.cors.preflight_response(headers)
                if response.status_code == 400:
                    cors_headers = {
                        name: value
                        for name, value in response.headers.items()
                        if name not in {"content-length", "content-type"}
                    }
                    response = _error_response(400, "CORS_REJECTED", "CORS preflight denied", request_id, headers=cors_headers)
                await response(scope, admitted, send_with_id)
            else:
                await self.cors(scope, admitted, send_with_id)
            return
        except PayloadValidationError as exc:
            if started:
                raise
            response = _error_response(exc.status_code, exc.code, exc.message, request_id)
        except Exception as exc:
            if started:
                raise
            _LOGGER.error("Request %s failed (%s)", request_id, type(exc).__name__)
            response = _error_response(500, "INTERNAL_ERROR", "Unexpected server error", request_id)

        await response(scope, receive, partial(self.cors.send, send=send_with_id, request_headers=headers))


def create_app(settings: PiCacheSettings | None = None) -> FastAPI:
    """Create configured FastAPI app with locked 8 routes."""
    cfg = settings or get_settings()
    service = EdgeCacheWorkbenchService(cfg)

    app = FastAPI(
        title="cachetools-pi-edge-cache",
        version=__version__,
        description=(
            "Memory-bounded, thermally adaptive, crash-durable & admission-firewalled Raspberry Pi 4B (4 GB RAM) "
            "edge AI cache API built atop unmodified tkem/cachetools"
        ),
        responses={
            200: {"headers": _REQUEST_ID_HEADER},
            400: _error_schema("Invalid request"),
            413: _error_schema("Request body exceeds configured limit"),
            422: _error_schema("Invalid body framing, JSON, or request fields"),
            500: _error_schema("Unexpected server error"),
        },
    )

    app.router.route_class = _StrictJSONRoute
    app.add_middleware(
        BoundedBodyAndRequestIdMiddleware,
        max_request_bytes=cfg.max_request_bytes,
        cors_origins=cfg.cors_origin_list(),
    )

    @app.exception_handler(EdgeCacheError)
    async def _handle_domain_error(request: Request, exc: EdgeCacheError) -> JSONResponse:
        message = exc.message if exc.status_code < 500 else "Unexpected server error"
        return _error_response(exc.status_code, exc.code, message, _req_id_from(request))

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(request: Request, _exc: RequestValidationError) -> JSONResponse:
        return _error_response(422, "VALIDATION_ERROR", "Request fields failed validation", _req_id_from(request))

    @app.exception_handler(HTTPException)
    async def _handle_http_error(request: Request, exc: HTTPException) -> JSONResponse:
        code, message = {
            400: ("INVALID_REQUEST", "Invalid request body"),
            404: ("NOT_FOUND", "Route not found"),
            405: ("METHOD_NOT_ALLOWED", "Method not allowed"),
            422: ("VALIDATION_ERROR", "Invalid JSON request body"),
        }.get(exc.status_code, ("HTTP_ERROR", "Request could not be completed"))
        return _error_response(exc.status_code, code, message, _req_id_from(request), headers=exc.headers)

    @app.get("/health", response_model=HealthResponse, tags=["health"])
    def health() -> HealthResponse:
        return HealthResponse(status="ok")

    @app.get("/api/v1/meta", response_model=MetaResponse, tags=["meta"])
    def get_meta() -> MetaResponse:
        return service.get_meta()

    @app.get("/api/v1/presets", response_model=PresetListResponse, tags=["inspector"])
    def list_presets_route() -> PresetListResponse:
        return service.list_presets()

    @app.post(
        "/api/v1/inspect/preset", response_model=InspectResponse, tags=["inspector"],
        responses={404: _error_schema("Unknown cache preset")},
    )
    def inspect_preset_route(body: PresetInspectRequest) -> InspectResponse:
        return service.inspect_preset(body.preset_id)

    @app.post("/api/v1/inspect/custom", response_model=InspectResponse, tags=["inspector"])
    def inspect_custom_route(body: CustomInspectRequest) -> InspectResponse:
        return service.inspect_custom(body)

    @app.post("/api/v1/lab/simulate", response_model=LabSimulateResponse, tags=["lab"])
    def simulate_lab_route(body: LabSimulateRequest) -> LabSimulateResponse:
        return service.simulate_lab(body)

    @app.post("/api/v1/security/audit", response_model=SecurityAuditResponse, tags=["security"])
    def security_audit_route(body: SecurityAuditRequest) -> SecurityAuditResponse:
        return service.run_security_audit(body)

    @app.get("/api/v1/benchmarks", response_model=BenchmarksResponse, tags=["benchmarks"])
    def get_benchmarks_route() -> BenchmarksResponse:
        return service.get_benchmarks()

    app.state.service = service
    return app


app = create_app()
