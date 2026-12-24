from __future__ import annotations

import logging
import re
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from alembic.config import Config as AlembicConfig
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy.exc import DataError, IntegrityError
from sqlalchemy.orm.exc import StaleDataError
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.app import __version__, errors, logs
from backend.app.api import accounts, evidence, insight, labs, library, validation
from backend.app.config import ROOT, Settings, get_settings
from backend.app.db import Database
from backend.app.models import WorkspaceBinding
from backend.app.security import Signer
from backend.app.services.jobs import Worker
from backend.app.services.work import HANDLERS

log = logging.getLogger("ptp.http")
API = "/api/v1"
DEFAULT_BODY_LIMIT = 1024 * 1024
_LARGE = re.compile(rf"^{API}/(telemetry/(upload|ingest)|rules/test|agent/jobs/[0-9a-f-]+/result)$")
_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
}


class BodyLimit:
    """Counts the bytes that arrive, because Content-Length can be missing or wrong."""

    def __init__(self, app: ASGIApp, large: int):
        self.app, self.large = app, large

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self.large if _LARGE.match(scope["path"]) else DEFAULT_BODY_LIMIT
        declared = dict(scope["headers"]).get(b"content-length", b"0")
        if not declared.isdigit() or int(declared) > limit:
            await self._refuse(limit)(scope, receive, send)
            return
        # Read ahead, so that the refusal can still be an ordinary answer.
        body = bytearray()
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > limit:
                await self._refuse(limit)(scope, receive, send)
                return
        sent = False

        async def replay() -> Message:
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay, send)

    @staticmethod
    def _refuse(limit: int) -> JSONResponse:
        return JSONResponse(errors.error_body("too_large", f"The request is larger than {limit} bytes"), 413)


def schema_problem(db: Database) -> str | None:
    config = AlembicConfig()
    config.set_main_option("script_location", str(ROOT / "backend" / "migrations"))
    head = ScriptDirectory.from_config(config).get_current_head()
    with db.engine.connect() as connection:
        current = MigrationContext.configure(connection).get_current_revision()
    return (
        None
        if current == head
        else f"The database is at revision {current}, the program needs {head}. Run 'ptp migrate'."
    )


def bind_workspace(db: Database, settings: Settings) -> None:
    """Fail closed before starting workers or serving requests, including on a concurrent bind."""
    with db.sessions.begin() as session:
        binding = session.get(WorkspaceBinding, 1)
        if binding is None:
            session.add(WorkspaceBinding(id=1, tenant=settings.tenant_id, project=settings.project_id))
        elif (binding.tenant, binding.project) != (settings.tenant_id, settings.project_id):
            raise RuntimeError("Database belongs to another tenant or project; use a separate database")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    logs.configure(settings.log_level)
    db = Database(settings.database_url)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if problem := schema_problem(db):
            raise RuntimeError(problem)
        bind_workspace(db, settings)
        app.state.jobs.start()
        yield
        app.state.jobs.stop()
        db.engine.dispose()

    app = FastAPI(
        title="Purple Team Detection Validation Platform",
        version=__version__,
        openapi_url=None,  # served behind the login by insight.openapi
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.settings, app.state.db = settings, db
    if settings.guessable_secret:
        logging.getLogger("ptp").warning("the secret is guessable; lab agents are refused. Run 'ptp init'")
    app.state.jobs = Worker(db, settings, HANDLERS)
    app.state.signer = Signer(settings.secret_key.get_secret_value())
    errors.install(app)
    api = APIRouter(prefix=API)
    for module in (accounts, library, validation, evidence, labs, insight):
        api.include_router(module.router)

    @api.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
    def unknown(path: str) -> None:
        raise errors.NotFound("No such API route")

    app.include_router(api)
    _serve_frontend(app, settings.frontend_dir)

    app.add_middleware(BodyLimit, large=settings.max_upload_bytes)
    app.middleware("http")(_observe)

    @app.exception_handler(StaleDataError)
    @app.exception_handler(IntegrityError)
    async def conflict(_: Request, exc: IntegrityError | StaleDataError) -> JSONResponse:
        """Also when something was deleted by another request while this one worked with it."""
        log.warning("integrity error", extra={"error": str(getattr(exc, "orig", exc))})
        return JSONResponse(errors.error_body("conflict", "The change conflicts with existing data"), 409)

    @app.exception_handler(DataError)
    async def bad_data(_: Request, exc: DataError) -> JSONResponse:
        log.warning("data error", extra={"error": str(exc.orig)})
        return JSONResponse(errors.error_body("invalid", "The database cannot store this value"), 422)

    return app


async def _observe(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    """Request id, access log, security headers, and one shape for unexpected errors."""
    token = logs.request_id.set(secrets.token_hex(8))
    started = time.perf_counter()
    try:
        if request.url.hostname not in request.app.state.settings.host_list:
            response: Response = JSONResponse(errors.error_body("bad_host", "Unknown host name"), 400)
        else:
            response = await call_next(request)
    except Exception:
        log.exception("unhandled error", extra={"method": request.method, "path": request.url.path})
        response = JSONResponse(errors.error_body("internal", "Something went wrong. See the server log."), 500)
    for name, value in _HEADERS.items():
        response.headers.setdefault(name, value)
    response.headers["X-Request-ID"] = logs.request_id.get()
    if request.url.path.startswith(API):
        response.headers.setdefault("Cache-Control", "no-store")
    log.info(
        "request",
        extra={
            "method": request.method,
            "path": request.url.path,
            "status": response.status_code,
            "ms": round((time.perf_counter() - started) * 1000, 1),
            "client": request.client.host if request.client else "",
        },
    )
    logs.request_id.reset(token)
    return response


def _serve_frontend(app: FastAPI, directory: Path) -> None:
    """The files are listed once at start; a request path is only ever looked up in that list."""
    files = (
        {f"/{p.relative_to(directory).as_posix()}": p for p in directory.rglob("*") if p.is_file()}
        if directory.is_dir()
        else {}
    )
    index = files.get("/index.html")

    @app.get("/{path:path}", include_in_schema=False)
    def frontend(path: str) -> Response:
        if found := files.get(f"/{path}"):
            cache = "public, max-age=31536000, immutable" if path.startswith("assets/") else "no-cache"
            return FileResponse(found, headers={"Cache-Control": cache})
        if index is None:
            raise errors.NotFound("The user interface is not built; run 'npm run build' in frontend/")
        if "." in path.rsplit("/", 1)[-1]:
            raise errors.NotFound("No such file")
        return FileResponse(index, headers={"Cache-Control": "no-cache"})
