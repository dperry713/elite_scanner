import redis
from fastapi import Request, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware
from app.config import settings

class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        # Setup Redis connection
        self.redis_client = redis.from_url(settings.REDIS_URL, decode_responses=True)

    async def dispatch(self, request: Request, call_next):
        # In testing or development without Redis active, fail gracefully
        try:
            client_ip = request.client.host if request.client else "unknown"
            
            # Exclude health check and documentation endpoints from rate limiting
            if request.url.path in ["/health", "/docs", "/openapi.json"]:
                return await call_next(request)

            key = f"rate_limit:{client_ip}"
            
            # Increment request counter
            current_requests = self.redis_client.incr(key)
            
            if current_requests == 1:
                # Set key expiry on first request in the window (60s)
                self.redis_client.expire(key, 60)
                
            if current_requests > settings.RATE_LIMIT_PER_MINUTE:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="API request rate limit exceeded. Please try again in a minute."
                )
        except redis.RedisError:
            # If Redis connection fails in development, proceed without rate limiting
            pass
        except HTTPException as e:
            # Re-raise HTTP exceptions to return appropriate status codes
            raise e

        return await call_next(request)
