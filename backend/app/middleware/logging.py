import time
import json
import logging
import uuid
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware

logger = logging.getLogger("elite_scanner")
logger.setLevel(logging.INFO)

# Setup basic console formatter
handler = logging.StreamHandler()
handler.setFormatter(logging.Formatter('%(message)s'))
logger.addHandler(handler)

class LoggingAndCorrelationMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        correlation_id = request.headers.get("X-Correlation-ID", str(uuid.uuid4()))
        start_time = time.time()
        
        # Attach correlation ID to request state
        request.state.correlation_id = correlation_id
        
        response = await call_next(request)
        
        # Return correlation ID in response headers for client diagnostics
        response.headers["X-Correlation-ID"] = correlation_id
        
        duration = time.time() - start_time
        
        # Formulate JSON-structured telemetry record
        log_payload = {
            "timestamp": time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            "correlation_id": correlation_id,
            "method": request.method,
            "path": request.url.path,
            "status_code": response.status_code,
            "duration_ms": round(duration * 1000, 2),
            "client_ip": request.client.host if request.client else "unknown"
        }
        
        logger.info(json.dumps(log_payload))
        return response
