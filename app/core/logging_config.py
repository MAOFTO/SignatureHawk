"""
Enhanced logging configuration for SignatureHawk
Provides structured logging, performance metrics, and comprehensive error tracking
"""

import json
import logging
import logging.config
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional
from pythonjsonlogger import jsonlogger

from app.core.config import get_settings


class CustomJsonFormatter(jsonlogger.JsonFormatter):
    """Custom JSON formatter with additional fields"""
    
    def add_fields(self, log_record, record, message):
        super().add_fields(log_record, record, message)
        
        # Add timestamp in ISO format
        if not log_record.get('timestamp'):
            log_record['timestamp'] = datetime.utcnow().isoformat()
        
        # Add log level
        if not log_record.get('level'):
            log_record['level'] = record.levelname
        
        # Add logger name
        if not log_record.get('logger'):
            log_record['logger'] = record.name
        
        # Add process and thread information
        if not log_record.get('process_id'):
            log_record['process_id'] = record.process
        if not log_record.get('thread_id'):
            log_record['thread_id'] = record.thread
        
        # Add module and function information
        if not log_record.get('module'):
            log_record['module'] = record.module
        if not log_record.get('function'):
            log_record['function'] = record.funcName
        if not log_record.get('line_number'):
            log_record['line_number'] = record.lineno


class PerformanceFilter(logging.Filter):
    """Filter to add performance metrics to log records"""
    
    def filter(self, record):
        # Add performance context if available
        if hasattr(record, 'performance_context'):
            record.performance_data = record.performance_context
        return True


class RequestContextFilter(logging.Filter):
    """Filter to add request context to log records"""
    
    def filter(self, record):
        # Add request context if available
        if hasattr(record, 'request_context'):
            record.request_data = record.request_context
        return True


class SecurityFilter(logging.Filter):
    """Filter to remove sensitive information from logs"""
    
    SENSITIVE_FIELDS = {
        'password', 'passphrase', 'key', 'certificate', 'token', 'secret',
        'pdf_data', 'pdf_b64', 'cert_pem', 'key_pem'
    }
    
    def filter(self, record):
        # Remove sensitive information from log records
        if hasattr(record, 'args') and isinstance(record.args, dict):
            for field in self.SENSITIVE_FIELDS:
                if field in record.args:
                    record.args[field] = '[REDACTED]'
        
        return True


class PerformanceLogger:
    """Performance logging utility"""
    
    def __init__(self, logger_name: str = "performance"):
        self.logger = logging.getLogger(logger_name)
        self.start_time = None
        self.operation_name = None
    
    def start_operation(self, operation_name: str, context: Dict[str, Any] = None):
        """Start timing an operation"""
        self.operation_name = operation_name
        self.start_time = time.time()
        
        self.logger.info(f"Operation started: {operation_name}", extra={
            "operation": operation_name,
            "action": "start",
            "context": context or {},
            "timestamp": datetime.utcnow().isoformat()
        })
    
    def end_operation(self, success: bool = True, context: Dict[str, Any] = None):
        """End timing an operation and log performance metrics"""
        if self.start_time is None:
            return
        
        duration = time.time() - self.start_time
        
        self.logger.info(f"Operation completed: {self.operation_name}", extra={
            "operation": self.operation_name,
            "action": "end",
            "duration_ms": round(duration * 1000, 2),
            "duration_seconds": round(duration, 3),
            "success": success,
            "context": context or {},
            "timestamp": datetime.utcnow().isoformat()
        })
        
        # Reset for next operation
        self.start_time = None
        self.operation_name = None
    
    def log_metric(self, metric_name: str, value: Any, unit: str = None, context: Dict[str, Any] = None):
        """Log a performance metric"""
        self.logger.info(f"Performance metric: {metric_name}", extra={
            "metric_name": metric_name,
            "metric_value": value,
            "metric_unit": unit,
            "context": context or {},
            "timestamp": datetime.utcnow().isoformat()
        })


class RequestLogger:
    """Request logging utility"""
    
    def __init__(self, logger_name: str = "request"):
        self.logger = logging.getLogger(logger_name)
    
    def log_request_start(self, request_id: str, method: str, url: str, client_ip: str = None, context: Dict[str, Any] = None):
        """Log the start of a request"""
        self.logger.info(f"Request started: {method} {url}", extra={
            "request_id": request_id,
            "method": method,
            "url": url,
            "client_ip": client_ip,
            "action": "request_start",
            "context": context or {},
            "timestamp": datetime.utcnow().isoformat()
        })
    
    def log_request_end(self, request_id: str, status_code: int, duration_ms: float, context: Dict[str, Any] = None):
        """Log the end of a request"""
        self.logger.info(f"Request completed: {status_code}", extra={
            "request_id": request_id,
            "status_code": status_code,
            "duration_ms": round(duration_ms, 2),
            "action": "request_end",
            "context": context or {},
            "timestamp": datetime.utcnow().isoformat()
        })
    
    def log_request_error(self, request_id: str, error: Exception, context: Dict[str, Any] = None):
        """Log a request error"""
        self.logger.error(f"Request error: {error}", extra={
            "request_id": request_id,
            "error_type": error.__class__.__name__,
            "error_message": str(error),
            "action": "request_error",
            "context": context or {},
            "timestamp": datetime.utcnow().isoformat()
        })


def setup_logging(
    log_level: str = "INFO",
    log_file: Optional[str] = None,
    enable_json: bool = True,
    enable_console: bool = True
) -> None:
    """
    Setup comprehensive logging configuration
    
    Args:
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_file: Optional log file path
        enable_json: Enable JSON formatted logging
        enable_console: Enable console logging
    """
    
    settings = get_settings()
    
    # Create logs directory if it doesn't exist
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
    
    # Configure logging
    config = {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "simple": {
                "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
            },
            "detailed": {
                "format": "%(asctime)s - %(name)s - %(levelname)s - %(module)s:%(funcName)s:%(lineno)d - %(message)s"
            }
        },
        "filters": {
            "performance": {
                "()": PerformanceFilter
            },
            "request_context": {
                "()": RequestContextFilter
            },
            "security": {
                "()": SecurityFilter
            }
        },
        "handlers": {},
        "loggers": {
            "": {  # Root logger
                "level": log_level.upper(),
                "handlers": [],
                "propagate": True
            },
            "app": {
                "level": log_level.upper(),
                "handlers": [],
                "propagate": False
            },
            "performance": {
                "level": "INFO",
                "handlers": [],
                "propagate": False
            },
            "request": {
                "level": "INFO",
                "handlers": [],
                "propagate": False
            },
            "security": {
                "level": "WARNING",
                "handlers": [],
                "propagate": False
            }
        }
    }
    
    # Add console handler
    if enable_console:
        if enable_json:
            config["formatters"]["json"] = {
                "()": CustomJsonFormatter,
                "format": "%(timestamp)s %(level)s %(logger)s %(module)s %(function)s %(message)s"
            }
            config["handlers"]["console"] = {
                "class": "logging.StreamHandler",
                "level": log_level.upper(),
                "formatter": "json",
                "filters": ["security"],
                "stream": sys.stdout
            }
        else:
            config["handlers"]["console"] = {
                "class": "logging.StreamHandler",
                "level": log_level.upper(),
                "formatter": "detailed",
                "filters": ["security"],
                "stream": sys.stdout
            }
        
        # Add console handler to all loggers
        for logger_name in config["loggers"]:
            config["loggers"][logger_name]["handlers"].append("console")
    
    # Add file handler
    if log_file:
        if enable_json:
            config["formatters"]["json_file"] = {
                "()": CustomJsonFormatter,
                "format": "%(timestamp)s %(level)s %(logger)s %(module)s %(function)s %(message)s"
            }
            config["handlers"]["file"] = {
                "class": "logging.handlers.RotatingFileHandler",
                "level": log_level.upper(),
                "formatter": "json_file",
                "filters": ["security"],
                "filename": log_file,
                "maxBytes": 10 * 1024 * 1024,  # 10MB
                "backupCount": 5
            }
        else:
            config["handlers"]["file"] = {
                "class": "logging.handlers.RotatingFileHandler",
                "level": log_level.upper(),
                "formatter": "detailed",
                "filters": ["security"],
                "filename": log_file,
                "maxBytes": 10 * 1024 * 1024,  # 10MB
                "backupCount": 5
            }
        
        # Add file handler to all loggers
        for logger_name in config["loggers"]:
            config["loggers"][logger_name]["handlers"].append("file")
    
    # Apply configuration
    logging.config.dictConfig(config)
    
    # Set specific log levels for external libraries
    logging.getLogger("uvicorn").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("fastapi").setLevel(logging.WARNING)
    logging.getLogger("pyhanko").setLevel(logging.WARNING)
    logging.getLogger("cryptography").setLevel(logging.WARNING)
    
    # Log configuration completion
    logger = logging.getLogger(__name__)
    logger.info("Logging configuration completed", extra={
        "log_level": log_level,
        "log_file": log_file,
        "enable_json": enable_json,
        "enable_console": enable_console
    })


def get_logger(name: str) -> logging.Logger:
    """Get a logger with the specified name"""
    return logging.getLogger(name)


def log_function_call(func_name: str, args: Dict[str, Any] = None, kwargs: Dict[str, Any] = None):
    """Decorator to log function calls with parameters"""
    def decorator(func):
        def wrapper(*args, **kwargs):
            logger = get_logger(func.__module__)
            
            # Log function call start
            logger.debug(f"Function call started: {func_name}", extra={
                "function": func_name,
                "action": "call_start",
                "args": args,
                "kwargs": kwargs,
                "timestamp": datetime.utcnow().isoformat()
            })
            
            try:
                result = func(*args, **kwargs)
                
                # Log successful completion
                logger.debug(f"Function call completed: {func_name}", extra={
                    "function": func_name,
                    "action": "call_end",
                    "success": True,
                    "timestamp": datetime.utcnow().isoformat()
                })
                
                return result
                
            except Exception as e:
                # Log error
                logger.error(f"Function call failed: {func_name}", extra={
                    "function": func_name,
                    "action": "call_error",
                    "error_type": e.__class__.__name__,
                    "error_message": str(e),
                    "success": False,
                    "timestamp": datetime.utcnow().isoformat()
                })
                raise
        
        return wrapper
    return decorator


def log_performance_metric(metric_name: str, value: Any, unit: str = None, context: Dict[str, Any] = None):
    """Log a performance metric"""
    logger = get_logger("performance")
    logger.info(f"Performance metric: {metric_name}", extra={
        "metric_name": metric_name,
        "metric_value": value,
        "metric_unit": unit,
        "context": context or {},
        "timestamp": datetime.utcnow().isoformat()
    })


def log_security_event(event_type: str, description: str, severity: str = "INFO", context: Dict[str, Any] = None):
    """Log a security event"""
    logger = get_logger("security")
    log_level = getattr(logging, severity.upper(), logging.INFO)
    
    logger.log(log_level, f"Security event: {event_type}", extra={
        "event_type": event_type,
        "description": description,
        "severity": severity.upper(),
        "context": context or {},
        "timestamp": datetime.utcnow().isoformat()
    })


# Initialize logging when module is imported
def init_logging():
    """Initialize logging with default configuration"""
    try:
        settings = get_settings()
        setup_logging(
            log_level=settings.LOG_LEVEL,
            enable_json=True,
            enable_console=True
        )
    except Exception as e:
        # Fallback to basic logging if configuration fails
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        logging.getLogger(__name__).warning(f"Failed to setup enhanced logging: {e}")


# Auto-initialize logging
init_logging()
