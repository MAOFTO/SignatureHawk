"""
Enhanced middleware for SignatureHawk
Provides request tracking, performance monitoring, and comprehensive error handling
"""

import time
import uuid
from typing import Callable, Dict, Any
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.base import RequestResponseEndpoint
from starlette.types import ASGIApp

from app.core.logging_config import RequestLogger, PerformanceLogger, log_security_event
from app.core.exceptions import create_user_friendly_error, log_exception_with_context


class RequestTrackingMiddleware(BaseHTTPMiddleware):
    """Middleware for comprehensive request tracking and performance monitoring"""
    
    def __init__(self, app: ASGIApp):
        super().__init__(app)
        self.request_logger = RequestLogger()
        self.performance_logger = PerformanceLogger()
    
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        # Generate unique request ID
        request_id = str(uuid.uuid4())
        request.state.request_id = request_id
        
        # Start timing
        start_time = time.time()
        
        # Extract request information
        method = request.method
        url = str(request.url)
        client_ip = self._get_client_ip(request)
        
        # Log request start
        self.request_logger.log_request_start(
            request_id=request_id,
            method=method,
            url=url,
            client_ip=client_ip,
            context={
                "user_agent": request.headers.get("user-agent"),
                "content_type": request.headers.get("content-type"),
                "content_length": request.headers.get("content-length")
            }
        )
        
        # Start performance tracking
        self.performance_logger.start_operation(
            operation_name=f"{method} {url}",
            context={
                "request_id": request_id,
                "method": method,
                "url": url,
                "client_ip": client_ip
            }
        )
        
        try:
            # Process request
            response = await call_next(request)
            
            # Calculate duration
            duration_ms = (time.time() - start_time) * 1000
            
            # Log successful completion
            self.request_logger.log_request_end(
                request_id=request_id,
                status_code=response.status_code,
                duration_ms=duration_ms,
                context={
                    "response_headers": dict(response.headers),
                    "response_size": response.headers.get("content-length")
                }
            )
            
            # End performance tracking
            self.performance_logger.end_operation(
                success=response.status_code < 400,
                context={
                    "status_code": response.status_code,
                    "duration_ms": duration_ms
                }
            )
            
            # Add request ID to response headers
            response.headers["X-Request-ID"] = request_id
            response.headers["X-Processing-Time"] = f"{duration_ms:.2f}ms"
            
            return response
            
        except Exception as e:
            # Calculate duration
            duration_ms = (time.time() - start_time) * 1000
            
            # Log error
            self.request_logger.log_request_error(
                request_id=request_id,
                error=e,
                context={
                    "method": method,
                    "url": url,
                    "client_ip": client_ip,
                    "duration_ms": duration_ms
                }
            )
            
            # End performance tracking
            self.performance_logger.end_operation(
                success=False,
                context={
                    "error_type": e.__class__.__name__,
                    "error_message": str(e),
                    "duration_ms": duration_ms
                }
            )
            
            # Log exception with context
            log_exception_with_context(e, {
                "request_id": request_id,
                "method": method,
                "url": url,
                "client_ip": client_ip,
                "duration_ms": duration_ms
            })
            
            # Re-raise the exception
            raise
    
    def _get_client_ip(self, request: Request) -> str:
        """Extract client IP address from request"""
        # Check for forwarded headers first
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        
        # Check for real IP header
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip
        
        # Fallback to client host
        return request.client.host if request.client else "unknown"


class SecurityMiddleware(BaseHTTPMiddleware):
    """Middleware for security monitoring and threat detection"""
    
    def __init__(self, app: ASGIApp):
        super().__init__(app)
        self.suspicious_patterns = [
            "script", "javascript", "vbscript", "onload", "onerror",
            "eval(", "document.cookie", "window.location"
        ]
    
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        # Check for suspicious patterns in headers
        self._check_suspicious_headers(request)
        
        # Check for suspicious patterns in query parameters
        self._check_suspicious_query_params(request)
        
        # Check for suspicious patterns in form data (if available)
        if request.method in ["POST", "PUT", "PATCH"]:
            await self._check_suspicious_form_data(request)
        
        # Process request
        response = await call_next(request)
        
        # Add security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        
        return response
    
    def _check_suspicious_headers(self, request: Request) -> None:
        """Check headers for suspicious patterns"""
        for header_name, header_value in request.headers.items():
            header_value_lower = header_value.lower()
            for pattern in self.suspicious_patterns:
                if pattern in header_value_lower:
                    log_security_event(
                        event_type="SUSPICIOUS_HEADER",
                        description=f"Suspicious pattern '{pattern}' found in header '{header_name}'",
                        severity="WARNING",
                        context={
                            "header_name": header_name,
                            "header_value": header_value,
                            "pattern": pattern,
                            "client_ip": self._get_client_ip(request)
                        }
                    )
    
    def _check_suspicious_query_params(self, request: Request) -> None:
        """Check query parameters for suspicious patterns"""
        for param_name, param_value in request.query_params.items():
            param_value_lower = str(param_value).lower()
            for pattern in self.suspicious_patterns:
                if pattern in param_value_lower:
                    log_security_event(
                        event_type="SUSPICIOUS_QUERY_PARAM",
                        description=f"Suspicious pattern '{pattern}' found in query parameter '{param_name}'",
                        severity="WARNING",
                        context={
                            "param_name": param_name,
                            "param_value": param_value,
                            "pattern": pattern,
                            "client_ip": self._get_client_ip(request)
                        }
                    )
    
    async def _check_suspicious_form_data(self, request: Request) -> None:
        """Check form data for suspicious patterns"""
        try:
            # Try to read form data without consuming the request
            form_data = await request.form()
            for field_name, field_value in form_data.items():
                if isinstance(field_value, str):
                    field_value_lower = field_value.lower()
                    for pattern in self.suspicious_patterns:
                        if pattern in field_value_lower:
                            log_security_event(
                                event_type="SUSPICIOUS_FORM_DATA",
                                description=f"Suspicious pattern '{pattern}' found in form field '{field_name}'",
                                severity="WARNING",
                                context={
                                    "field_name": field_name,
                                    "field_value": field_value,
                                    "pattern": pattern,
                                    "client_ip": self._get_client_ip(request)
                                }
                            )
        except Exception:
            # Ignore errors when reading form data
            pass
    
    def _get_client_ip(self, request: Request) -> str:
        """Extract client IP address from request"""
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip
        
        return request.client.host if request.client else "unknown"


class ErrorHandlingMiddleware(BaseHTTPMiddleware):
    """Middleware for comprehensive error handling and user-friendly responses"""
    
    def __init__(self, app: ASGIApp):
        super().__init__(app)
    
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        try:
            return await call_next(request)
        except Exception as e:
            # Create user-friendly error response
            error_response = create_user_friendly_error(
                error=e,
                include_details=request.headers.get("x-debug-mode") == "true",
                language=request.headers.get("accept-language", "en").split(",")[0].split("-")[0]
            )
            
            # Log the error with request context
            log_exception_with_context(e, {
                "request_id": getattr(request.state, 'request_id', 'unknown'),
                "method": request.method,
                "url": str(request.url),
                "client_ip": self._get_client_ip(request),
                "headers": dict(request.headers)
            })
            
            # Return appropriate HTTP status code
            status_code = self._get_status_code_for_error(e)
            
            from fastapi.responses import JSONResponse
            return JSONResponse(
                status_code=status_code,
                content=error_response,
                headers={
                    "X-Request-ID": getattr(request.state, 'request_id', 'unknown'),
                    "X-Error-Type": error_response["error"]["type"]
                }
            )
    
    def _get_status_code_for_error(self, error: Exception) -> int:
        """Determine appropriate HTTP status code for an error"""
        from fastapi import HTTPException
        
        if isinstance(error, HTTPException):
            return error.status_code
        
        # Map error types to status codes
        error_type = error.__class__.__name__
        
        if "Validation" in error_type:
            return 422
        elif "Certificate" in error_type or "Security" in error_type:
            return 400
        elif "PDF" in error_type:
            return 400
        elif "Configuration" in error_type:
            return 500
        else:
            return 500
    
    def _get_client_ip(self, request: Request) -> str:
        """Extract client IP address from request"""
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip
        
        return request.client.host if request.client else "unknown"


class PerformanceMonitoringMiddleware(BaseHTTPMiddleware):
    """Middleware for performance monitoring and metrics collection"""
    
    def __init__(self, app: ASGIApp):
        super().__init__(app)
        self.performance_logger = PerformanceLogger()
    
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        # Start performance monitoring
        operation_name = f"{request.method} {request.url.path}"
        self.performance_logger.start_operation(
            operation_name=operation_name,
            context={
                "request_id": getattr(request.state, 'request_id', 'unknown'),
                "method": request.method,
                "url": str(request.url),
                "path": request.url.path,
                "query_params": dict(request.query_params)
            }
        )
        
        try:
            # Process request
            response = await call_next(request)
            
            # End performance monitoring
            self.performance_logger.end_operation(
                success=response.status_code < 400,
                context={
                    "status_code": response.status_code,
                    "response_size": response.headers.get("content-length")
                }
            )
            
            return response
            
        except Exception as e:
            # End performance monitoring with error
            self.performance_logger.end_operation(
                success=False,
                context={
                    "error_type": e.__class__.__name__,
                    "error_message": str(e)
                }
            )
            raise


def setup_middleware(app: ASGIApp) -> None:
    """Setup all middleware for the application"""
    
    # Add middleware in order (last added is first executed)
    app.add_middleware(PerformanceMonitoringMiddleware)
    app.add_middleware(ErrorHandlingMiddleware)
    app.add_middleware(SecurityMiddleware)
    app.add_middleware(RequestTrackingMiddleware)
