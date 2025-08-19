"""
Health check endpoint
"""

import time
from fastapi import APIRouter, Request
from app.core.config import get_settings
from app.models import HealthResponse

router = APIRouter()

@router.get("/", response_model=HealthResponse)
async def health_check(request: Request) -> HealthResponse:
    """Health check endpoint"""
    settings = get_settings()
    return HealthResponse(
        status="ok",
        service=settings.APP_NAME,
        version=settings.APP_VERSION,
        timestamp=time.time(),
        request_id=getattr(request.state, 'request_id', 'unknown')
    )
