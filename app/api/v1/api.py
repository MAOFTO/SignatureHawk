"""
Main API router for SignatureHawk v1
Includes all endpoint routers
"""

from fastapi import APIRouter

from app.api.v1.endpoints import sign, health, info

api_router = APIRouter()

# Include endpoint routers
api_router.include_router(sign.router, prefix="/sign", tags=["signing"])
api_router.include_router(health.router, prefix="/health", tags=["health"])
api_router.include_router(info.router, prefix="/info", tags=["info"])
