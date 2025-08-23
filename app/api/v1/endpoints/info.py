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
            "visible_signatures": {
                "enabled": True,
                "features": [
                    "Page positioning with coordinates",
                    "Customizable text templates with placeholders",
                    "Font size control (6-24 points)",
                    "Text color customization (hex format)",
                    "Background color options",
                    "Border width and color control",
                    "Automatic page rotation and zoom scaling",
                    "Multiple signature positions support"
                ],
                "placeholders": ["%(signer)s", "%(timestamp)s", "%(date)s", "%(reason)s", "%(location)s"],
                "coordinate_system": "PDF points (72 points = 1 inch)",
                "minimum_area": "50x20 points"
            },
            "transfer_notes": True,
            "graceful_degradation": True,
            "file_limits": {
                "max_upload_size_mb": settings.MAX_UPLOAD_MB,
                "max_file_size_mb": settings.MAX_FILE_SIZE_MB,
                "min_file_size_kb": settings.MIN_FILE_SIZE_KB,
                "validation": "Automatic file size validation with configurable limits"
            },
            "security": {
                "key_strength_validation": True,
                "rsa_minimum_bits": 2048,
                "ecdsa_supported_curves": ["P-256", "P-384", "P-521"],
                "pades_compliance": True
            }
        },
        request_id=getattr(request.state, 'request_id', 'unknown')
    )
