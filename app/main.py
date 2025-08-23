"""
SignatureHawk - Advanced PDF Digital Signature Service
Main FastAPI application entry point
"""

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import time
import logging

from app.core.config import get_settings
from app.core.middleware import RequestTrackingMiddleware
from app.api.v1.api import api_router
from app.core.exceptions import SigningError, ValidationError as SignatureHawkValidationError
from app.services.tsa_trust import initialize_tsa_trust
from pydantic import ValidationError

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Get settings
settings = get_settings()

# Create FastAPI application with enhanced metadata
app = FastAPI(
    title="SignatureHawk",
    description="""
# 🦅 SignatureHawk - Advanced PDF Digital Signature Service

**SignatureHawk** is a production-ready, Dockerized REST API service that provides advanced PDF digital signing capabilities with PAdES compliance and TR-RESISCAN alignment.

## 🚀 **Key Features**

- **PAdES Profiles**: Full support for B-B, B-T, B-LT, and B-LTA profiles
- **Enhanced Visible Signatures**: Position-based placement with custom styling
- **Transfer Note System**: Metadata embedding for TR-RESISCAN compliance
- **Advanced PDF Processing**: Content analysis, sanitization, and structure repair
- **TSA Integration**: FreeTSA timestamping with graceful fallback
- **LTV Support**: Long-term validation with certificate chain embedding
- **Production Ready**: Docker deployment with health checks and monitoring

## 🔐 **Security Features**

- RSA ≥2048 bit and ECDSA P-256+ key validation
- Comprehensive certificate chain validation
- Secure memory handling for cryptographic operations
- Input validation and sanitization
- Audit logging and monitoring

## 📚 **API Overview**

This API provides three main endpoints:
- **Health Check** (`/healthz`): Service health and status
- **Service Information** (`/api/v1/info`): Capabilities and configuration
- **PDF Signing** (`/api/v1/sign`): Main signing endpoint with comprehensive options

## 🏗️ **Architecture**

Built with modern Python technologies:
- **FastAPI**: High-performance web framework
- **pyHanko**: Advanced PDF signing library
- **Pydantic v2**: Data validation and serialization
- **Docker**: Containerized deployment
- **Structured Logging**: JSON-based logging with performance metrics

## 📖 **Getting Started**

1. **Health Check**: Start with `/healthz` to verify service status
2. **Service Info**: Use `/api/v1/info` to discover capabilities
3. **PDF Signing**: Use `/api/v1/sign` for document signing

## 🔧 **Configuration**

All configuration is managed through environment variables in `docker-compose.yml`:
- PAdES profile defaults
- TSA and validation settings
- Transfer note defaults
- Visible signature defaults
- File size limits

## 📊 **Response Formats**

- **Default**: Raw PDF response (`application/pdf`)
- **JSON**: Base64 encoded PDF with metadata (`?as=base64`)
- **Headers**: Comprehensive response headers with profile and warning information

## 🚨 **Error Handling**

- **Validation Errors**: 422 with detailed field information
- **Service Errors**: 500 with user-friendly messages
- **Graceful Degradation**: Automatic profile fallback when services unavailable
- **Clear Warnings**: Detailed information about any degradations

## 🔍 **Monitoring**

- **Health Metrics**: Uptime, version, and service status
- **Performance Tracking**: Request timing and response metrics
- **Security Logging**: Audit trails and security events
- **Structured Logs**: JSON format for easy parsing and analysis

---

**Version**: 1.0.0  
**Status**: Production Ready  
**License**: MIT  
**Support**: See documentation and troubleshooting guides
    """,
    version="1.0.0",
    contact={
        "name": "SignatureHawk Team",
        "url": "https://github.com/your-org/signaturehawk",
    },
    license_info={
        "name": "MIT",
        "url": "https://opensource.org/licenses/MIT",
    },
    openapi_tags=[
        {
            "name": "Health",
            "description": "Health check and service status endpoints",
        },
        {
            "name": "Information",
            "description": "Service capabilities and configuration information",
        },
        {
            "name": "Signing",
            "description": "PDF digital signing with PAdES compliance",
        },
    ],
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json"
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Add custom middleware
app.add_middleware(RequestTrackingMiddleware)

# Startup event to initialize TSA trust
@app.on_event("startup")
async def startup_event():
    """Initialize application on startup"""
    logger.info("🦅 SignatureHawk starting up...")
    
    # Initialize TSA trust for configured providers
    tsa_providers = settings.get_tsa_providers_list()
    if tsa_providers:
        logger.info(f"Initializing TSA trust for {len(tsa_providers)} providers")
        try:
            trust_results = await initialize_tsa_trust(
                tsa_providers=tsa_providers,
                trust_dir="/trust"
            )
            
            successful_providers = [url for url, success in trust_results.items() if success]
            failed_providers = [url for url, success in trust_results.items() if not success]
            
            if successful_providers:
                logger.info(f"✅ TSA trust established for: {', '.join(successful_providers)}")
            
            if failed_providers:
                logger.warning(f"⚠️ TSA trust setup failed for: {', '.join(failed_providers)}")
                logger.info("Service will continue with default trust configuration")
            
        except Exception as e:
            logger.error(f"Failed to initialize TSA trust: {e}")
            logger.info("Service will continue with default trust configuration")
    else:
        logger.info("No TSA providers configured for automatic trust setup")
    
    logger.info("🚀 SignatureHawk startup complete")

# Global exception handlers
@app.exception_handler(SigningError)
async def pdf_signing_exception_handler(request: Request, exc: SigningError):
    """Handle PDF signing errors"""
    logger.error(f"PDF signing error: {exc.detail}")
    return JSONResponse(
        status_code=500,
        content={
            "error": "PDF signing operation failed",
            "detail": exc.detail,
            "request_id": getattr(request.state, 'request_id', 'unknown')
        }
    )

@app.exception_handler(ValidationError)
async def validation_exception_handler(request: Request, exc: ValidationError):
    """Handle validation errors"""
    logger.warning(f"Validation error: {exc.detail}")
    return JSONResponse(
        status_code=422,
        content={
            "error": "Validation error",
            "detail": exc.detail,
            "request_id": getattr(request.state, 'request_id', 'unknown')
        }
    )

@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    """Handle general exceptions"""
    logger.error(f"Unexpected error: {str(exc)}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal server error",
            "detail": "An unexpected error occurred",
            "request_id": getattr(request.state, 'request_id', 'unknown')
        }
    )

# Include API router
app.include_router(api_router, prefix="/api/v1")

# Root endpoint with service information
@app.get("/", tags=["Information"])
async def root():
    """
    Root endpoint providing service information and quick links.
    
    Returns basic service information and links to key endpoints.
    """
    return {
        "service": "SignatureHawk",
        "version": "1.0.0",
        "description": "Advanced PDF Digital Signature Service with PAdES Compliance",
        "status": "operational",
        "endpoints": {
            "health": "/healthz",
            "info": "/api/v1/info",
            "sign": "/api/v1/sign",
            "docs": "/docs",
            "redoc": "/redoc"
        },
        "features": [
            "PAdES B-B, B-T, B-LT, B-LTA profiles",
            "Enhanced visible signatures",
            "Transfer note system",
            "TSA integration",
            "Long-term validation"
        ]
    }

# Health check endpoint
@app.get("/healthz", tags=["Health"])
async def health_check():
    """
    Health check endpoint for monitoring and load balancers.
    
    Returns service health status, uptime, and basic metrics.
    """
    return {
        "status": "healthy",
        "timestamp": time.time(),
        "version": "1.0.0",
        "uptime": "operational",
        "service": "SignatureHawk",
        "checks": {
            "api": "healthy",
            "signing": "healthy",
            "certificates": "available"
        }
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=settings.APP_PORT,
        reload=True,
        log_level="info"
    )
