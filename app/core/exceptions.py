"""
Enhanced exception handling for SignatureHawk
Provides user-friendly error messages and proper error categorization
"""

import logging
from typing import Any, Dict, List, Optional, Union
from fastapi import HTTPException, status
from pydantic import ValidationError

logger = logging.getLogger(__name__)


class SignatureHawkError(Exception):
    """Base exception class for SignatureHawk"""
    
    def __init__(self, message: str, error_code: str = None, details: Dict[str, Any] = None):
        super().__init__(message)
        self.message = message
        self.error_code = error_code or "UNKNOWN_ERROR"
        self.details = details or {}
        
        # Log the error
        logger.error(f"SignatureHawkError: {self.error_code} - {message}", extra={
            "error_code": self.error_code,
            "details": self.details
        })


class ValidationError(SignatureHawkError):
    """Validation-related errors"""
    
    def __init__(self, message: str, field: str = None, value: Any = None, details: Dict[str, Any] = None):
        super().__init__(message, "VALIDATION_ERROR", details)
        self.field = field
        self.value = value


class CertificateError(SignatureHawkError):
    """Certificate and key-related errors"""
    
    def __init__(self, message: str, cert_type: str = None, details: Dict[str, Any] = None):
        super().__init__(message, "CERTIFICATE_ERROR", details)
        self.cert_type = cert_type


class PDFProcessingError(SignatureHawkError):
    """PDF processing and manipulation errors"""
    
    def __init__(self, message: str, operation: str = None, details: Dict[str, Any] = None):
        super().__init__(message, "PDF_PROCESSING_ERROR", details)
        self.operation = operation


class SigningError(SignatureHawkError):
    """PDF signing operation errors"""
    
    def __init__(self, message: str, profile: str = None, details: Dict[str, Any] = None):
        super().__init__(message, "SIGNING_ERROR", details)
        self.profile = profile


class TSAError(SignatureHawkError):
    """Timestamp authority errors"""
    
    def __init__(self, message: str, tsa_url: str = None, details: Dict[str, Any] = None):
        super().__init__(message, "TSA_ERROR", details)
        self.tsa_url = tsa_url


class ConfigurationError(SignatureHawkError):
    """Configuration and environment errors"""
    
    def __init__(self, message: str, config_key: str = None, details: Dict[str, Any] = None):
        super().__init__(message, "CONFIGURATION_ERROR", details)
        self.config_key = config_key


class SecurityError(SignatureHawkError):
    """Security and access control errors"""
    
    def __init__(self, message: str, security_context: str = None, details: Dict[str, Any] = None):
        super().__init__(message, "SECURITY_ERROR", details)
        self.security_context = security_context


def create_user_friendly_error(
    error: Exception,
    include_details: bool = False,
    language: str = "en"
) -> Dict[str, Any]:
    """
    Create user-friendly error response from any exception
    
    Args:
        error: The exception that occurred
        include_details: Whether to include technical details
        language: Language for error messages (future localization support)
    
    Returns:
        Dict containing user-friendly error information
    """
    
    # Handle SignatureHawk errors
    if isinstance(error, SignatureHawkError):
        error_response = {
            "error": {
                "type": error.error_code,
                "message": error.message,
                "user_message": _get_user_message(error.error_code, error.message, language),
                "suggestion": _get_suggestion(error.error_code, language)
            }
        }
        
        if include_details:
            error_response["error"]["details"] = error.details
            error_response["error"]["technical_info"] = {
                "exception_type": error.__class__.__name__,
                "error_code": error.error_code
            }
        
        return error_response
    
    # Handle Pydantic validation errors
    elif isinstance(error, ValidationError):
        return _handle_pydantic_validation_error(error, include_details, language)
    
    # Handle HTTP exceptions
    elif isinstance(error, HTTPException):
        return _handle_http_exception(error, include_details, language)
    
    # Handle generic exceptions
    else:
        return _handle_generic_exception(error, include_details, language)


def _get_user_message(error_code: str, technical_message: str, language: str) -> str:
    """Get user-friendly error message based on error code"""
    
    user_messages = {
        "VALIDATION_ERROR": {
            "en": "The provided data is not valid. Please check your input and try again.",
            "de": "Die bereitgestellten Daten sind nicht gültig. Bitte überprüfen Sie Ihre Eingabe und versuchen Sie es erneut."
        },
        "CERTIFICATE_ERROR": {
            "en": "There was an issue with the certificate or key. Please verify your credentials.",
            "de": "Es gab ein Problem mit dem Zertifikat oder Schlüssel. Bitte überprüfen Sie Ihre Anmeldedaten."
        },
        "PDF_PROCESSING_ERROR": {
            "en": "The PDF file could not be processed. Please ensure it's a valid PDF document.",
            "de": "Die PDF-Datei konnte nicht verarbeitet werden. Bitte stellen Sie sicher, dass es sich um ein gültiges PDF-Dokument handelt."
        },
        "SIGNING_ERROR": {
            "en": "The PDF signing operation failed. Please try again or contact support.",
            "de": "Der PDF-Signiervorgang ist fehlgeschlagen. Bitte versuchen Sie es erneut oder kontaktieren Sie den Support."
        },
        "TSA_ERROR": {
            "en": "Timestamp service is temporarily unavailable. Your document will be signed without a timestamp.",
            "de": "Der Zeitstempel-Service ist vorübergehend nicht verfügbar. Ihr Dokument wird ohne Zeitstempel signiert."
        },
        "CONFIGURATION_ERROR": {
            "en": "Service configuration error. Please contact system administrator.",
            "de": "Fehler bei der Dienstkonfiguration. Bitte kontaktieren Sie den Systemadministrator."
        },
        "SECURITY_ERROR": {
            "en": "Security validation failed. Please check your permissions and try again.",
            "de": "Sicherheitsvalidierung fehlgeschlagen. Bitte überprüfen Sie Ihre Berechtigungen und versuchen Sie es erneut."
        }
    }
    
    return user_messages.get(error_code, {}).get(language, technical_message)


def _get_suggestion(error_code: str, language: str) -> str:
    """Get helpful suggestion based on error code"""
    
    suggestions = {
        "VALIDATION_ERROR": {
            "en": "Check that all required fields are filled and values are in the correct format.",
            "de": "Überprüfen Sie, dass alle erforderlichen Felder ausgefüllt sind und die Werte im richtigen Format vorliegen."
        },
        "CERTIFICATE_ERROR": {
            "en": "Ensure your certificate and private key are valid and not expired.",
            "de": "Stellen Sie sicher, dass Ihr Zertifikat und privater Schlüssel gültig und nicht abgelaufen sind."
        },
        "PDF_PROCESSING_ERROR": {
            "en": "Try opening the PDF in a PDF viewer to ensure it's not corrupted.",
            "de": "Versuchen Sie, die PDF in einem PDF-Viewer zu öffnen, um sicherzustellen, dass sie nicht beschädigt ist."
        },
        "SIGNING_ERROR": {
            "en": "Verify that the PDF is not password-protected and try with a different PAdES profile.",
            "de": "Überprüfen Sie, dass die PDF nicht passwortgeschützt ist, und versuchen Sie es mit einem anderen PAdES-Profil."
        },
        "TSA_ERROR": {
            "en": "This is a temporary issue. Your document will still be signed securely.",
            "de": "Dies ist ein vorübergehendes Problem. Ihr Dokument wird trotzdem sicher signiert."
        },
        "CONFIGURATION_ERROR": {
            "en": "This is a system issue. Please contact support with the error details.",
            "de": "Dies ist ein Systemproblem. Bitte kontaktieren Sie den Support mit den Fehlerdetails."
        },
        "SECURITY_ERROR": {
            "en": "Verify your authentication credentials and permissions.",
            "de": "Überprüfen Sie Ihre Authentifizierungsdaten und Berechtigungen."
        }
    }
    
    return suggestions.get(error_code, {}).get(language, "Please try again or contact support.")


def _handle_pydantic_validation_error(
    error: ValidationError,
    include_details: bool,
    language: str
) -> Dict[str, Any]:
    """Handle Pydantic validation errors"""
    
    # Extract field-specific errors
    field_errors = []
    for err in error.errors():
        field_errors.append({
            "field": err["loc"][-1] if err["loc"] else "unknown",
            "message": err["msg"],
            "type": err["type"]
        })
    
    error_response = {
        "error": {
            "type": "VALIDATION_ERROR",
            "message": "Data validation failed",
            "user_message": _get_user_message("VALIDATION_ERROR", "Data validation failed", language),
            "suggestion": _get_suggestion("VALIDATION_ERROR", language),
            "field_errors": field_errors
        }
    }
    
    if include_details:
        error_response["error"]["details"] = {
            "validation_errors": error.errors(),
            "model": error.model.__name__ if hasattr(error, 'model') else "Unknown"
        }
    
    return error_response


def _handle_http_exception(
    error: HTTPException,
    include_details: bool,
    language: str
) -> Dict[str, Any]:
    """Handle FastAPI HTTP exceptions"""
    
    error_response = {
        "error": {
            "type": f"HTTP_{error.status_code}",
            "message": error.detail,
            "user_message": _get_http_user_message(error.status_code, error.detail, language),
            "suggestion": _get_http_suggestion(error.status_code, language)
        }
    }
    
    if include_details:
        error_response["error"]["details"] = {
            "status_code": error.status_code,
            "headers": getattr(error, 'headers', {})
        }
    
    return error_response


def _handle_generic_exception(
    error: Exception,
    include_details: bool,
    language: str
) -> Dict[str, Any]:
    """Handle generic exceptions"""
    
    error_response = {
        "error": {
            "type": "INTERNAL_ERROR",
            "message": "An unexpected error occurred",
            "user_message": _get_user_message("INTERNAL_ERROR", "An unexpected error occurred", language),
            "suggestion": "Please try again later or contact support if the problem persists."
        }
    }
    
    if include_details:
        error_response["error"]["details"] = {
            "exception_type": error.__class__.__name__,
            "exception_message": str(error)
        }
    
    return error_response


def _get_http_user_message(status_code: int, detail: str, language: str) -> str:
    """Get user-friendly message for HTTP status codes"""
    
    http_messages = {
        400: {
            "en": "The request could not be processed. Please check your input and try again.",
            "de": "Die Anfrage konnte nicht verarbeitet werden. Bitte überprüfen Sie Ihre Eingabe und versuchen Sie es erneut."
        },
        401: {
            "en": "Authentication is required to access this resource.",
            "de": "Zur Nutzung dieser Ressource ist eine Authentifizierung erforderlich."
        },
        403: {
            "en": "You don't have permission to access this resource.",
            "de": "Sie haben keine Berechtigung, auf diese Ressource zuzugreifen."
        },
        404: {
            "en": "The requested resource was not found.",
            "de": "Die angeforderte Ressource wurde nicht gefunden."
        },
        413: {
            "en": "The file is too large. Please use a smaller file.",
            "de": "Die Datei ist zu groß. Bitte verwenden Sie eine kleinere Datei."
        },
        422: {
            "en": "The request data is invalid. Please check your input.",
            "de": "Die Anfragedaten sind ungültig. Bitte überprüfen Sie Ihre Eingabe."
        },
        429: {
            "en": "Too many requests. Please wait a moment and try again.",
            "de": "Zu viele Anfragen. Bitte warten Sie einen Moment und versuchen Sie es erneut."
        },
        500: {
            "en": "An internal server error occurred. Please try again later.",
            "de": "Ein interner Serverfehler ist aufgetreten. Bitte versuchen Sie es später erneut."
        },
        503: {
            "en": "The service is temporarily unavailable. Please try again later.",
            "de": "Der Dienst ist vorübergehend nicht verfügbar. Bitte versuchen Sie es später erneut."
        }
    }
    
    return http_messages.get(status_code, {}).get(language, detail)


def _get_http_suggestion(status_code: int, language: str) -> str:
    """Get helpful suggestion for HTTP status codes"""
    
    http_suggestions = {
        400: {
            "en": "Review your request parameters and ensure all required fields are provided.",
            "de": "Überprüfen Sie Ihre Anfrageparameter und stellen Sie sicher, dass alle erforderlichen Felder bereitgestellt werden."
        },
        401: {
            "en": "Provide valid authentication credentials in your request.",
            "de": "Stellen Sie gültige Authentifizierungsdaten in Ihrer Anfrage bereit."
        },
        403: {
            "en": "Contact your administrator to request access to this resource.",
            "de": "Kontaktieren Sie Ihren Administrator, um Zugriff auf diese Ressource zu beantragen."
        },
        404: {
            "en": "Check the URL and ensure the resource exists.",
            "de": "Überprüfen Sie die URL und stellen Sie sicher, dass die Ressource existiert."
        },
        413: {
            "en": "Reduce the file size or contact support for large file processing.",
            "de": "Reduzieren Sie die Dateigröße oder kontaktieren Sie den Support für die Verarbeitung großer Dateien."
        },
        422: {
            "en": "Validate your input data and ensure it meets the required format.",
            "de": "Validieren Sie Ihre Eingabedaten und stellen Sie sicher, dass sie dem erforderlichen Format entsprechen."
        },
        429: {
            "en": "Implement rate limiting in your application or wait before making new requests.",
            "de": "Implementieren Sie Ratenbegrenzung in Ihrer Anwendung oder warten Sie, bevor Sie neue Anfragen stellen."
        },
        500: {
            "en": "This is a server-side issue. Please try again later or contact support.",
            "de": "Dies ist ein serverseitiges Problem. Bitte versuchen Sie es später erneut oder kontaktieren Sie den Support."
        },
        503: {
            "en": "The service is undergoing maintenance. Please try again later.",
            "de": "Der Dienst wird gewartet. Bitte versuchen Sie es später erneut."
        }
    }
    
    return http_suggestions.get(status_code, {}).get(language, "Please try again or contact support.")


def log_exception_with_context(
    error: Exception,
    context: Dict[str, Any],
    level: str = "ERROR"
) -> None:
    """
    Log exception with additional context information
    
    Args:
        error: The exception that occurred
        context: Additional context information
        level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
    """
    
    log_data = {
        "exception_type": error.__class__.__name__,
        "exception_message": str(error),
        "context": context
    }
    
    if hasattr(error, 'error_code'):
        log_data["error_code"] = error.error_code
    
    if hasattr(error, 'details'):
        log_data["details"] = error.details
    
    # Use appropriate logging level
    log_method = getattr(logger, level.lower(), logger.error)
    log_method(f"Exception occurred: {error.__class__.__name__}: {error}", extra=log_data)
