"""
Service information endpoint
"""

from fastapi import APIRouter, Request
from app.core.config import get_settings
from app.models import InfoResponse, PAdESProfile, DigestAlgorithm

router = APIRouter()

@router.get("/", response_model=InfoResponse)
async def get_info(request: Request) -> InfoResponse:
    """Get service information and capabilities"""
    settings = get_settings()
    return InfoResponse(
        service=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="PDF Digital Signature Service with PAdES compliance and TR-RESISCAN alignment",
        capabilities={
            "pades_profiles": [profile.value for profile in PAdESProfile],
            "digest_algorithms": [algo.value for algo in DigestAlgorithm],
            "signature_formats": ["PAdES"],
            "tsa_support": True,
            "ltv_support": True,
            "tr_resiscan_support": True,
            "visible_signatures": True,
            "transfer_notes": True,
            "graceful_degradation": True,
            "max_upload_size_mb": settings.MAX_UPLOAD_MB
        },
        request_id=getattr(request.state, 'request_id', 'unknown')
    )
