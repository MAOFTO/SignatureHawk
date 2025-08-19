"""
Custom validators for SignatureHawk models
"""

import base64
import re
from typing import Any, Optional
from cryptography import x509
from cryptography.hazmat.primitives import serialization


def validate_base64_pdf(pdf_data: str) -> bool:
    """
    Validate that base64 string contains PDF data
    """
    try:
        decoded = base64.b64decode(pdf_data)
        # Check PDF magic number
        return decoded.startswith(b'%PDF-')
    except Exception:
        return False


def validate_pem_certificate(cert_pem: str) -> bool:
    """
    Validate PEM certificate format and parse it
    """
    try:
        # Try to load the certificate
        cert_bytes = cert_pem.encode('utf-8')
        x509.load_pem_x509_certificate(cert_bytes)
        return True
    except Exception:
        return False


def validate_pem_private_key(key_pem: str, passphrase: Optional[str] = None) -> bool:
    """
    Validate PEM private key format and parse it
    """
    try:
        key_bytes = key_pem.encode('utf-8')
        passphrase_bytes = passphrase.encode('utf-8') if passphrase else None
        serialization.load_pem_private_key(key_bytes, password=passphrase_bytes)
        return True
    except Exception:
        return False


def validate_digest_algorithm(algorithm: str) -> bool:
    """
    Validate digest algorithm (SHA-1 is forbidden per PDR)
    """
    allowed_algorithms = ['sha256', 'sha384', 'sha512']
    return algorithm.lower() in allowed_algorithms


def validate_pades_profile(profile: str) -> bool:
    """
    Validate PAdES profile
    """
    valid_profiles = ['B-B', 'B-T', 'B-LT', 'B-LTA']
    return profile in valid_profiles


def validate_signature_rectangle(rect: list) -> bool:
    """
    Validate signature rectangle coordinates
    """
    if len(rect) != 4:
        return False
    
    try:
        x1, y1, x2, y2 = [float(coord) for coord in rect]
        # Check that rectangle is valid (x1 < x2, y1 < y2)
        return x1 < x2 and y1 < y2 and all(coord >= 0 for coord in rect)
    except (ValueError, TypeError):
        return False


def validate_page_number(page: int, max_pages: Optional[int] = None) -> bool:
    """
    Validate page number for visible signature
    """
    if page < 1:
        return False
    
    if max_pages is not None and page > max_pages:
        return False
    
    return True


def validate_tsa_url(url: str) -> bool:
    """
    Validate TSA URL format
    """
    # Basic URL validation
    url_pattern = re.compile(
        r'^https?://'  # http:// or https://
        r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,6}\.?|'  # domain...
        r'localhost|'  # localhost...
        r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'  # ...or ip
        r'(?::\d+)?'  # optional port
        r'(?:/?|[/?]\S+)$', re.IGNORECASE)
    
    return bool(url_pattern.match(url))


def validate_file_size(content: str, max_size_mb: int = 25) -> bool:
    """
    Validate base64 content size
    """
    try:
        # Calculate approximate size (base64 is ~33% larger than binary)
        content_size_bytes = len(content) * 3 / 4
        max_size_bytes = max_size_mb * 1024 * 1024
        return content_size_bytes <= max_size_bytes
    except Exception:
        return False


def validate_iso8601_datetime(dt_string: str) -> bool:
    """
    Validate ISO 8601 datetime format
    """
    iso_pattern = re.compile(
        r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$'
    )
    return bool(iso_pattern.match(dt_string))


def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename for safe storage
    """
    # Remove or replace unsafe characters
    safe_chars = re.sub(r'[^a-zA-Z0-9._-]', '_', filename)
    # Limit length
    return safe_chars[:255]


def validate_pseudonym(pseudonym: str) -> bool:
    """
    Validate operator pseudonym format
    """
    # Allow alphanumeric, dash, underscore, max 50 chars
    if len(pseudonym) > 50:
        return False
    
    pattern = re.compile(r'^[a-zA-Z0-9_-]+$')
    return bool(pattern.match(pseudonym))


def extract_certificate_subject(cert_pem: str) -> Optional[str]:
    """
    Extract subject DN from PEM certificate
    """
    try:
        cert_bytes = cert_pem.encode('utf-8')
        cert = x509.load_pem_x509_certificate(cert_bytes)
        return cert.subject.rfc4514_string()
    except Exception:
        return None
