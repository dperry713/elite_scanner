from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.db import init_db
from app.auth.router import router as auth_router
from app.audit_engine.router import router as audit_router
from app.scan_orchestrator.router import router as scan_router
from app.compliance_engine.router import router as compliance_router
from app.reporting_engine.router import router as reporting_router
from app.policy_manager.router import router as policy_router
from app.middleware.logging import LoggingAndCorrelationMiddleware
from app.middleware.rate_limit import RateLimitMiddleware

app = FastAPI(
    title="Elite Scanner",
    description="Enterprise Compliance and Security Automation Platform",
    version="1.0.0"
)

# Register custom middleware
app.add_middleware(LoggingAndCorrelationMiddleware)
app.add_middleware(RateLimitMiddleware)

# Set up CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, restrict this
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
def on_startup():
    init_db()

@app.get("/health")
def health_check():
    return {"status": "healthy", "service": "Elite Scanner API"}

app.include_router(auth_router)
app.include_router(audit_router)
app.include_router(scan_router)
app.include_router(compliance_router)
app.include_router(reporting_router)
app.include_router(policy_router)







# Router registrations will be added here as we implement the phases.
