"""
Custom validators for SignatureHawk models
"""

import base64
import re
from typing import Any, Optional, Union
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec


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


def validate_key_strength(key_pem: str, passphrase: Optional[str] = None) -> tuple[bool, str]:
    """
    Validate cryptographic key strength for PAdES compliance
    
    Returns:
        tuple: (is_valid, error_message)
    """
    try:
        key_bytes = key_pem.encode('utf-8')
        passphrase_bytes = passphrase.encode('utf-8') if passphrase else None
        
        # Load the private key
        key = serialization.load_pem_private_key(key_bytes, password=passphrase_bytes)
        
        if isinstance(key, rsa.RSAPrivateKey):
            # RSA key strength validation
            key_size = key.key_size
            if key_size < 2048:
                return False, f"RSA key size {key_size} bits is insufficient. Minimum required: 2048 bits for PAdES compliance."
            elif key_size < 3072:
                return True, f"RSA key size {key_size} bits meets minimum requirements. Consider upgrading to 3072+ bits for enhanced security."
            else:
                return True, f"RSA key size {key_size} bits is excellent for PAdES compliance."
                
        elif isinstance(key, ec.EllipticCurvePrivateKey):
            # ECDSA key strength validation
            curve_name = key.curve.name
            if curve_name in ['secp256r1', 'P-256']:
                return True, f"ECDSA curve {curve_name} meets PAdES requirements (P-256 equivalent)."
            elif curve_name in ['secp384r1', 'P-384']:
                return True, f"ECDSA curve {curve_name} exceeds PAdES requirements (P-384)."
            elif curve_name in ['secp521r1', 'P-521']:
                return True, f"ECDSA curve {curve_name} exceeds PAdES requirements (P-521)."
            else:
                return False, f"ECDSA curve {curve_name} is not recommended for PAdES. Use P-256, P-384, or P-521 curves."
        else:
            return False, f"Unsupported key type: {type(key).__name__}. Only RSA and ECDSA keys are supported."
            
    except Exception as e:
        return False, f"Key strength validation failed: {str(e)}"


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


def validate_file_size(content: Union[str, bytes], max_size_mb: int = 25) -> tuple[bool, str]:
    """
    Validate file content size with enhanced error messages
    
    Args:
        content: File content as string (base64) or bytes
        max_size_mb: Maximum allowed size in MB
        
    Returns:
        tuple: (is_valid, error_message)
    """
    try:
        if isinstance(content, str):
            # Base64 content - calculate approximate size
            content_size_bytes = len(content) * 3 / 4
        else:
            # Binary content
            content_size_bytes = len(content)
        
        max_size_bytes = max_size_mb * 1024 * 1024
        
        if content_size_bytes > max_size_bytes:
            size_mb = content_size_bytes / (1024 * 1024)
            return False, f"File size {size_mb:.1f}MB exceeds maximum allowed size of {max_size_mb}MB"
        
        return True, f"File size {content_size_bytes / (1024 * 1024):.1f}MB is within limits"
        
    except Exception as e:
        return False, f"File size validation failed: {str(e)}"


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
