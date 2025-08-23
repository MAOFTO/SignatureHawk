"""
Enhanced error response models for SignatureHawk
Provides structured error responses with user-friendly messages and suggestions
"""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ErrorDetail(BaseModel):
    """Detailed error information for a specific field"""
    
    field: str = Field(..., description="Field name that caused the error")
    message: str = Field(..., description="Technical error message")
    value: Optional[Any] = Field(None, description="Value that caused the error")
    error_type: str = Field(..., description="Type of validation error")


class ErrorResponse(BaseModel):
    """Enhanced error response with user-friendly information"""
    
    error: Dict[str, Any] = Field(..., description="Error information")
    
    class Config:
        schema_extra = {
            "example": {
                "error": {
                    "type": "VALIDATION_ERROR",
                    "message": "Data validation failed",
                    "user_message": "The provided data is not valid. Please check your input and try again.",
                    "suggestion": "Check that all required fields are filled and values are in the correct format.",
                    "field_errors": [
                        {
                            "field": "pdf_b64",
                            "message": "Invalid PDF data",
                            "value": "[REDACTED]",
                            "error_type": "validation_error"
                        }
                    ]
                }
            }
        }


class ValidationErrorResponse(ErrorResponse):
    """Response for validation errors"""
    
    error: Dict[str, Any] = Field(..., description="Validation error details")
    
    class Config:
        schema_extra = {
            "example": {
                "error": {
                    "type": "VALIDATION_ERROR",
                    "message": "Data validation failed",
                    "user_message": "The provided data is not valid. Please check your input and try again.",
                    "suggestion": "Check that all required fields are filled and values are in the correct format.",
                    "field_errors": [
                        {
                            "field": "profile",
                            "message": "Invalid PAdES profile",
                            "value": "INVALID_PROFILE",
                            "error_type": "enum"
                        }
                    ]
                }
            }
        }


class CertificateErrorResponse(ErrorResponse):
    """Response for certificate and key errors"""
    
    error: Dict[str, Any] = Field(..., description="Certificate error details")
    
    class Config:
        schema_extra = {
            "example": {
                "error": {
                    "type": "CERTIFICATE_ERROR",
                    "message": "Certificate validation failed",
                    "user_message": "There was an issue with the certificate or key. Please verify your credentials.",
                    "suggestion": "Ensure your certificate and private key are valid and not expired.",
                    "details": {
                        "cert_type": "signing_certificate",
                        "issue": "expired_certificate"
                    }
                }
            }
        }


class PDFProcessingErrorResponse(ErrorResponse):
    """Response for PDF processing errors"""
    
    error: Dict[str, Any] = Field(..., description="PDF processing error details")
    
    class Config:
        schema_extra = {
            "example": {
                "error": {
                    "type": "PDF_PROCESSING_ERROR",
                    "message": "PDF content analysis failed",
                    "user_message": "The PDF file could not be processed. Please ensure it's a valid PDF document.",
                    "suggestion": "Try opening the PDF in a PDF viewer to ensure it's not corrupted.",
                    "details": {
                        "operation": "content_analysis",
                        "issue": "corrupted_pdf"
                    }
                }
            }
        }


class SigningErrorResponse(ErrorResponse):
    """Response for PDF signing errors"""
    
    error: Dict[str, Any] = Field(..., description="Signing error details")
    
    class Config:
        schema_extra = {
            "example": {
                "error": {
                    "type": "SIGNING_ERROR",
                    "message": "PDF signing operation failed",
                    "user_message": "The PDF signing operation failed. Please try again or contact support.",
                    "suggestion": "Verify that the PDF is not password-protected and try with a different PAdES profile.",
                    "details": {
                        "profile": "B-LTA",
                        "issue": "password_protected_pdf"
                    }
                }
            }
        }


class TSAErrorResponse(ErrorResponse):
    """Response for timestamp authority errors"""
    
    error: Dict[str, Any] = Field(..., description="TSA error details")
    
    class Config:
        schema_extra = {
            "example": {
                "error": {
                    "type": "TSA_ERROR",
                    "message": "Timestamp service unavailable",
                    "user_message": "Timestamp service is temporarily unavailable. Your document will be signed without a timestamp.",
                    "suggestion": "This is a temporary issue. Your document will still be signed securely.",
                    "details": {
                        "tsa_url": "https://freetsa.org/tsr",
                        "issue": "service_unavailable"
                    }
                }
            }
        }


class ConfigurationErrorResponse(ErrorResponse):
    """Response for configuration errors"""
    
    error: Dict[str, Any] = Field(..., description="Configuration error details")
    
    class Config:
        schema_extra = {
            "example": {
                "error": {
                    "type": "CONFIGURATION_ERROR",
                    "message": "Service configuration error",
                    "user_message": "Service configuration error. Please contact system administrator.",
                    "suggestion": "This is a system issue. Please contact support with the error details.",
                    "details": {
                        "config_key": "TSA_URL",
                        "issue": "invalid_url"
                    }
                }
            }
        }


class SecurityErrorResponse(ErrorResponse):
    """Response for security-related errors"""
    
    error: Dict[str, Any] = Field(..., description="Security error details")
    
    class Config:
        schema_extra = {
            "example": {
                "error": {
                    "type": "SECURITY_ERROR",
                    "message": "Security validation failed",
                    "user_message": "Security validation failed. Please check your permissions and try again.",
                    "suggestion": "Verify your authentication credentials and permissions.",
                    "details": {
                        "security_context": "file_upload",
                        "issue": "file_size_exceeded"
                    }
                }
            }
        }


class InternalErrorResponse(ErrorResponse):
    """Response for internal server errors"""
    
    error: Dict[str, Any] = Field(..., description="Internal error details")
    
    class Config:
        schema_extra = {
            "example": {
                "error": {
                    "type": "INTERNAL_ERROR",
                    "message": "An unexpected error occurred",
                    "user_message": "An internal server error occurred. Please try again later.",
                    "suggestion": "Please try again later or contact support if the problem persists.",
                    "request_id": "12345-67890-abcde"
                }
            }
        }


class HTTPErrorResponse(ErrorResponse):
    """Response for HTTP-specific errors"""
    
    error: Dict[str, Any] = Field(..., description="HTTP error details")
    
    class Config:
        schema_extra = {
            "example": {
                "error": {
                    "type": "HTTP_413",
                    "message": "File too large",
                    "user_message": "The file is too large. Please use a smaller file.",
                    "suggestion": "Reduce the file size or contact support for large file processing.",
                    "details": {
                        "status_code": 413,
                        "max_size_mb": 25,
                        "actual_size_mb": 30
                    }
                }
            }
        }


# Union type for all error responses
ErrorResponseUnion = (
    ValidationErrorResponse |
    CertificateErrorResponse |
    PDFProcessingErrorResponse |
    SigningErrorResponse |
    TSAErrorResponse |
    ConfigurationErrorResponse |
    SecurityErrorResponse |
    InternalErrorResponse |
    HTTPErrorResponse
)
