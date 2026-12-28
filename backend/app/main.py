"""FastAPI application entry point for LLMShield.

Implements:
- Lifespan management (SQLite WAL initialization, signing key generation, system RBAC seeding).
- RFC 7807 Problem Details global exception handling.
- Versioned API routing under /api/v1.
- Top-level liveness/readiness probes.
"""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
import os
from typing import Any

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from backend.app.api.v1.api_router import api_v1_router
from backend.app.api.v1.health import liveness_probe, readiness_probe
from backend.app.core.config import settings
from backend.app.core.crypto import (
    get_or_create_platform_signing_key,
    public_key_to_hex,
)
from backend.app.core.exceptions import (
    AuthorizationExpiredError,
    KeyManagementError,
    LLMShieldError,
    ReplayAttackDetectedError,
    ResourceNotFoundError,
    TargetNotFoundError,
)
from backend.app.core.logging import logger
from backend.app.db.session import SyncSessionLocal, init_sqlite_file_database
from backend.app.services.organization_service import (
    seed_system_roles_and_permissions,
    seed_default_users_and_organization,
    seed_target_authorizations,
)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan manager initializing database and security keys."""
    logger.info("Initializing LLMShield application lifecycle...")

    # 1. Initialize SQLite database WAL mode
    if settings.is_sqlite:
        init_sqlite_file_database(settings.DATABASE_SYNC_URL)

    # 2. Ensure Ed25519 signing key exists
    signing_key = get_or_create_platform_signing_key(settings.SIGNING_KEY_PATH)
    pub_hex = public_key_to_hex(signing_key.public_key())
    logger.info(f"Platform signing key verified. Public key hex: {pub_hex}")

    # 3. Seed default system roles, default organization, and RBAC test accounts
    session = SyncSessionLocal()
    try:
        seed_system_roles_and_permissions(session)
        seed_default_users_and_organization(session)
        seed_target_authorizations(session)
        session.commit()
        logger.info("System RBAC roles, default organization, pre-seeded users, and target authorizations verified.")
    except Exception as e:
        session.rollback()
        logger.error(f"Failed to seed system roles, default organization, and users: {e}", exc_info=True)
    finally:
        session.close()

    logger.info(f"{settings.APP_NAME} v{settings.APP_VERSION} ready.")
    yield
    logger.info("LLMShield application shutting down gracefully.")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    application = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="Enterprise AI Security Testing, Deterministic Red Teaming, and Forensic Trace Auditing Platform.",
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    # CORS configuration - strict origins, never wildcard when credentials enabled
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ALLOWED_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    # Security Headers Middleware (CSP, HSTS, X-Content-Type-Options, Frame Options, etc.)
    @application.middleware("http")
    async def add_security_headers(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self';"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=(), payment=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if settings.SECURE_HSTS_ENABLED:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    # Mount top-level health and readiness probes
    application.add_api_route("/health", liveness_probe, methods=["GET"], tags=["Probes"])
    application.add_api_route("/readiness", readiness_probe, methods=["GET"], tags=["Probes"])

    # Mount versioned API router
    application.include_router(api_v1_router, prefix="/api/v1")

    # Mount static assets and dashboard SPA
    static_dir = os.path.join(os.path.dirname(__file__), "static")
    if os.path.exists(static_dir):
        application.mount("/static", StaticFiles(directory=static_dir), name="static")

    @application.api_route("/dashboard", methods=["GET", "HEAD"], include_in_schema=False)
    @application.api_route("/app", methods=["GET", "HEAD"], include_in_schema=False)
    def serve_dashboard() -> Any:
        index_file = os.path.join(static_dir, "index.html")
        if os.path.exists(index_file):
            return FileResponse(index_file)
        return JSONResponse(status_code=404, content={"message": "Dashboard not found"})

    # Global Exception Handlers (RFC 7807 Problem Details)
    @application.exception_handler(ReplayAttackDetectedError)
    async def replay_attack_handler(request: Request, exc: ReplayAttackDetectedError) -> JSONResponse:
        logger.warning(f"Replay attack detected at {request.url.path}: {exc}")
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "type": "https://errors.llmshield.ai/replay-attack",
                "title": "Replay Attack Detected",
                "status": 409,
                "detail": str(exc),
                "instance": request.url.path,
            },
        )

    @application.exception_handler(AuthorizationExpiredError)
    async def auth_expired_handler(request: Request, exc: AuthorizationExpiredError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "type": "https://errors.llmshield.ai/authorization-expired",
                "title": "Target Authorization Expired",
                "status": 403,
                "detail": str(exc),
                "instance": request.url.path,
            },
        )

    @application.exception_handler(ResourceNotFoundError)
    async def resource_not_found_handler(request: Request, exc: ResourceNotFoundError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={
                "type": "https://errors.llmshield.ai/not-found",
                "title": "Resource Not Found",
                "status": 404,
                "detail": str(exc),
                "instance": request.url.path,
            },
        )

    @application.exception_handler(KeyManagementError)
    async def key_management_handler(request: Request, exc: KeyManagementError) -> JSONResponse:
        logger.error(f"Cryptographic key error: {exc}", exc_info=True)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "type": "https://errors.llmshield.ai/key-error",
                "title": "Cryptographic Key Management Error",
                "status": 500,
                "detail": "A cryptographic key error occurred on the server.",
                "instance": request.url.path,
            },
        )

    @application.exception_handler(LLMShieldError)
    async def general_llmshield_error_handler(request: Request, exc: LLMShieldError) -> JSONResponse:
        sc = 400 if type(exc) is LLMShieldError else exc.status_code
        headers = {"WWW-Authenticate": "Bearer"} if sc == status.HTTP_401_UNAUTHORIZED else None
        return JSONResponse(
            status_code=sc,
            content={
                "type": f"https://errors.llmshield.ai/{exc.error_code.lower()}",
                "title": exc.error_code,
                "status": sc,
                "detail": exc.detail,
                "instance": request.url.path,
                "extra": exc.extra,
            },
            headers=headers,
        )

    @application.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            content={
                "type": "https://errors.llmshield.ai/validation-error",
                "title": "Request Validation Failed",
                "status": 422,
                "detail": "One or more request parameters failed schema validation.",
                "instance": request.url.path,
                "errors": exc.errors(),
            },
        )

    @application.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "type": f"https://errors.llmshield.ai/http-{exc.status_code}",
                "title": "HTTP Error",
                "status": exc.status_code,
                "detail": exc.detail,
                "instance": request.url.path,
            },
            headers=exc.headers,
        )

    @application.get("/", summary="Root application info")
    def root(request: Request) -> Any:
        accept = request.headers.get("accept", "")
        if "text/html" in accept and os.path.exists(os.path.join(static_dir, "index.html")):
            return RedirectResponse(url="/dashboard")
        return {
            "app": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "docs": "/docs",
            "dashboard": "/dashboard",
            "health": "/health",
            "api_v1": "/api/v1",
        }

    return application


app = create_app()
