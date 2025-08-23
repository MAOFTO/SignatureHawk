"""
Pydantic models for SignatureHawk API request and response validation
Based on PDR section 6.2 request schema and 6.3 response schema
"""

import base64
from enum import Enum
from typing import List, Optional, Union, Dict, Any
from pydantic import BaseModel, Field, field_validator, model_validator


class PAdESProfile(str, Enum):
    """PAdES signature profiles"""
    B_B = "B-B"
    B_T = "B-T"
    B_LT = "B-LT"
    B_LTA = "B-LTA"


class DigestAlgorithm(str, Enum):
    """Supported digest algorithms (SHA-1 disabled per PDR)"""
    SHA256 = "sha256"
    SHA384 = "sha384"
    SHA512 = "sha512"


class VisibleSignature(BaseModel):
    """Visible signature configuration with position-based placement and image stamps"""
    
    # Position-based placement
    position: str = Field(
        default="bottom-right",
        description="Signature position: 'top-left', 'top-right', 'bottom-left', 'bottom-right'"
    )
    
    margin: float = Field(
        default=20.0,
        ge=0.0,
        le=100.0,
        description="Margin from page borders in points (72 points = 1 inch)"
    )
    
    # Image stamp (optional)
    image_path: Optional[str] = Field(
        default=None,
        description="Path to custom image file (PNG/JPG) to use as stamp. If not provided, uses pyHanko default"
    )
    
    # Text customization for default stamp
    custom_text: Optional[str] = Field(
        default=None,
        description="Custom text to override default stamp text. Available placeholders: %(signer)s, %(timestamp)s, %(organization)s"
    )
    
    # Legacy fields for backward compatibility (deprecated)
    page: Optional[int] = Field(
        default=None,
        ge=1,
        description="DEPRECATED: Use 'position' instead. Page number for signature placement"
    )
    
    rect: Optional[List[float]] = Field(
        default=None,
        description="DEPRECATED: Use 'position' and 'margin' instead. Rectangle coordinates [x1, y1, x2, y2]"
    )
    
    # Appearance customization
    font_size: Optional[float] = Field(
        default=10.0,
        ge=6.0,
        le=24.0,
        description="Font size for text in points (only applies to default stamp)"
    )
    
    text_color: Optional[str] = Field(
        default="#000000",
        description="Text color in hex format (only applies to default stamp)"
    )
    
    background_color: Optional[str] = Field(
        default=None,
        description="Background color in hex format (only applies to default stamp)"
    )
    
    border_width: Optional[float] = Field(
        default=1.0,
        ge=0.0,
        le=5.0,
        description="Border width in points (only applies to default stamp)"
    )
    
    border_color: Optional[str] = Field(
        default="#000000",
        description="Border color in hex format (only applies to default stamp)"
    )
    
    # Signature size configuration
    width: Optional[float] = Field(
        default=None,
        ge=50.0,
        le=500.0,
        description="Signature width in points (72 points = 1 inch). If not provided, uses environment default or 200pts"
    )
    
    height: Optional[float] = Field(
        default=None,
        ge=30.0,
        le=300.0,
        description="Signature height in points (72 points = 1 inch). If not provided, uses environment default or 80pts"
    )
    
    @field_validator('position')
    @classmethod
    def validate_position(cls, v):
        valid_positions = ['top-left', 'top-right', 'bottom-left', 'bottom-right']
        if v not in valid_positions:
            raise ValueError(f'Position must be one of: {valid_positions}')
        return v
    
    @field_validator('text_color', 'background_color', 'border_color')
    @classmethod
    def validate_color(cls, v):
        if v is not None:
            import re
            if not re.match(r'^#[0-9A-Fa-f]{6}$', v):
                raise ValueError('Color must be in hex format (e.g., #FF0000)')
        return v
    
    @field_validator('image_path')
    @classmethod
    def validate_image_path(cls, v):
        if v is not None:
            # Check if file exists and has valid extension
            import os
            if not os.path.exists(v):
                raise ValueError(f'Image file not found: {v}')
            
            valid_extensions = ['.png', '.jpg', '.jpeg']
            file_ext = os.path.splitext(v)[1].lower()
            if file_ext not in valid_extensions:
                raise ValueError(f'Image must be PNG or JPG format, got: {file_ext}')
        return v


# TransferNote classes removed - no longer used with simple field approach


class SignRequest(BaseModel):
    """
    PDF signing request model
    Supports both JSON and multipart form data as per PDR section 6.2
    """
    
    # PDF content (required for JSON mode, optional for multipart)
    pdf_b64: Optional[str] = Field(
        default=None,
        description="Base64-encoded PDF content (required for JSON requests)"
    )
    
    # PAdES configuration
    profile: PAdESProfile = Field(
        default=PAdESProfile.B_LTA,
        description="Target PAdES profile"
    )
    digest: DigestAlgorithm = Field(
        default=DigestAlgorithm.SHA512,
        description="Digest algorithm for signature"
    )
    field_name: str = Field(
        default="Signature1",
        description="Name of the signature field"
    )
    
    # Signature metadata
    reason: Optional[str] = Field(
        default=None,
        description="Reason for signing"
    )
    location: Optional[str] = Field(
        default=None,
        description="Location of signing"
    )
    contact_info: Optional[str] = Field(
        default=None,
        description="Contact information of signer"
    )
    
    # Visible signature
    visible: Optional[VisibleSignature] = Field(
        default=None,
        description="Visible signature configuration"
    )
    
    # TSA and validation settings
    tsa_url: Optional[str] = Field(
        default=None,
        description="Timestamp Authority URL (overrides default)"
    )
    allow_fetching: Optional[bool] = Field(
        default=None,
        description="Allow OCSP/CRL fetching for LTV (overrides default)"
    )
    
    # Trust configuration
    trust_roots_b64: List[str] = Field(
        default_factory=list,
        description="Additional trust roots/intermediates as base64 PEM"
    )
    
    # Legacy transfer_note field removed - use simple fields instead
    
    # Simple transfer note fields (alternative to full transfer_note object)
    transfer_note_organization: Optional[str] = Field(
        default=None,
        description="Organization name for transfer note (overrides config default)"
    )
    transfer_note_statement: Optional[str] = Field(
        default=None,
        description="Statement that digital equals scan original (overrides config default)"
    )
    transfer_note_server: Optional[str] = Field(
        default=None,
        description="Server name for transfer note (overrides config default)"
    )
    
    # Certificate and key (can be provided per request)
    cert_pem: Optional[str] = Field(
        default=None,
        description="Signing certificate in PEM format"
    )
    cert_pem_b64: Optional[str] = Field(
        default=None,
        description="Signing certificate as base64-encoded PEM"
    )
    key_pem: Optional[str] = Field(
        default=None,
        description="Private key in PEM format"
    )
    key_pem_b64: Optional[str] = Field(
        default=None,
        description="Private key as base64-encoded PEM"
    )
    key_passphrase: Optional[str] = Field(
        default=None,
        description="Private key passphrase"
    )
    chain_pem: Optional[str] = Field(
        default=None,
        description="Certificate chain in PEM format"
    )
    
    @field_validator('pdf_b64')
    def validate_pdf_b64(cls, v):
        if v is not None:
            try:
                # Validate base64 encoding
                base64.b64decode(v)
            except Exception:
                raise ValueError('Invalid base64 encoding for pdf_b64')
        return v
    
    @field_validator('cert_pem_b64', 'key_pem_b64')
    def validate_pem_b64(cls, v):
        if v is not None:
            try:
                # Validate base64 encoding
                decoded = base64.b64decode(v)
                # Basic PEM format check
                if not (b'-----BEGIN' in decoded and b'-----END' in decoded):
                    raise ValueError('Invalid PEM format in base64 data')
            except Exception:
                raise ValueError('Invalid base64 encoding for PEM data')
        return v
    
    @model_validator(mode='after')
    def validate_certificate_key_pair(self):
        """Ensure certificate and key are provided together"""
        cert_pem = self.cert_pem
        cert_pem_b64 = self.cert_pem_b64
        key_pem = self.key_pem
        key_pem_b64 = self.key_pem_b64
        
        # Check if any cert is provided
        has_cert = cert_pem is not None or cert_pem_b64 is not None
        # Check if any key is provided
        has_key = key_pem is not None or key_pem_b64 is not None
        
        # If one is provided, both should be provided
        if has_cert and not has_key:
            raise ValueError('Private key must be provided when certificate is specified')
        if has_key and not has_cert:
            raise ValueError('Certificate must be provided when private key is specified')
        
        return self


class SignResponse(BaseModel):
    """PDF signing response model as per PDR section 6.3"""
    
    profile_requested: str = Field(
        description="Originally requested PAdES profile"
    )
    profile_effective: str = Field(
        description="Actually achieved PAdES profile (may be downgraded)"
    )
    signer_subject: str = Field(
        description="Subject DN of the signing certificate"
    )
    warnings: List[str] = Field(
        default_factory=list,
        description="List of warnings (e.g., TSA unreachable, JBIG2 detected)"
    )
    pdf_b64: str = Field(
        description="Base64-encoded signed PDF (when as=base64 or Accept: application/json)"
    )


class ErrorResponse(BaseModel):
    """Standard error response model"""
    
    error: str = Field(
        description="Error type or category"
    )
    detail: str = Field(
        description="Detailed error message"
    )
    request_id: str = Field(
        description="Request ID for correlation"
    )
    timestamp: Optional[float] = Field(
        default=None,
        description="Error timestamp"
    )


class HealthResponse(BaseModel):
    """Health check response model"""
    
    status: str = Field(
        description="Health status (ok, error)"
    )
    service: str = Field(
        description="Service name"
    )
    version: str = Field(
        description="Service version"
    )
    timestamp: Optional[float] = Field(
        default=None,
        description="Response timestamp"
    )
    request_id: Optional[str] = Field(
        default=None,
        description="Request ID"
    )


class InfoResponse(BaseModel):
    """Service information response model"""
    
    service: str = Field(
        description="Service name"
    )
    version: str = Field(
        description="Service version"
    )
    description: str = Field(
        description="Service description"
    )
    capabilities: Dict[str, Any] = Field(
        description="Service capabilities and supported features"
    )
    request_id: Optional[str] = Field(
        default=None,
        description="Request ID"
    )
