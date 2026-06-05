from celery import Celery
from app.config import settings

celery = Celery(
    "elite_scanner",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL
)

celery.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
)

# Import tasks explicitly to register them
import app.scan_orchestrator.tasks

