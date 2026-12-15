import logging
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from backend.models.database import init_db
from backend.api.routes import router
from backend.api import portal_routes
from backend.services.portal import portal_settings
from fastapi import Request
from fastapi.responses import JSONResponse
import asyncio

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class _HidePortalPoll(logging.Filter):
    """The controller polls the session list every 2 s; keep that out of the access log."""
    def filter(self, record):
        return "/api/internal/portal/sessions" not in record.getMessage()


logging.getLogger("uvicorn.access").addFilter(_HidePortalPoll())

app = FastAPI(title="Self-Healing ZTNA Dashboard API")

# Setup CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # For prototype, allow all origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.middleware("http")
async def lab_hosts_only_reach_portal(request: Request, call_next):
    """Mininet hosts reach the backend through the portal node. They may use
    the sign-in pages and nothing else (no dashboard API, no ingest, no reset)."""
    ip = request.client.host if request.client else None
    path = request.url.path
    if portal_settings().in_host_subnet(ip) and not (path == "/portal" or path.startswith("/portal/")):
        return JSONResponse(status_code=403, content={"detail": "Lab hosts may only use the sign-in portal at /portal"})
    return await call_next(request)


@app.on_event("startup")
async def on_startup():
    logger.info("Initializing SQLite Database...")
    init_db()
    s = portal_settings()
    if s.enabled:
        logger.info(f"[PORTAL] captive portal ENABLED: hosts sign in at http://{s.portal_ip}:{s.portal_port}/portal "
                    f"(session {s.session_ttl_seconds:.0f}s, {len(s.users)} user(s))")
    else:
        logger.info("[PORTAL] captive portal disabled")
    asyncio.get_running_loop().create_task(portal_routes.expiry_loop())

app.include_router(router, prefix="/api")
app.include_router(portal_routes.api_router, prefix="/api")
app.include_router(portal_routes.page_router, prefix="/portal")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
