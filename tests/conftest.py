"""
Pytest configuration and common fixtures for SignatureHawk tests
"""

import pytest
import os
import sys
from pathlib import Path

# Add the app directory to the Python path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))

@pytest.fixture
def test_pdf_data():
    """Create minimal test PDF data for testing"""
    return b"%PDF-1.4\n1 0 obj\n<<\n/Type /Catalog\n/Pages 2 0 R\n>>\nendobj\n2 0 obj\n<<\n/Type /Pages\n/Count 1\n/Kids [3 0 R]\n>>\nendobj\n3 0 obj\n<<\n/Type /Page\n/Parent 2 0 R\n/MediaBox [0 0 612 792]\n>>\nendobj\nxref\n0 4\n0000000000 65535 f\n0000000009 00000 n\n0000000074 00000 n\n0000000123 00000 n\ntrailer\n<<\n/Size 4\n/Root 1 0 R\n>>\nstartxref\n200\n%%EOF"

@pytest.fixture
def test_certificates():
    """Load test certificates from .keys directory"""
    try:
        with open(".keys/myCert.pem", 'r') as f:
            cert_pem = f.read()
        with open(".keys/key.pem", 'r') as f:
            key_pem = f.read()
        return cert_pem, key_pem
    except FileNotFoundError:
        pytest.skip("Test certificates not found in .keys directory")

@pytest.fixture
def output_dir():
    """Create temporary output directory for tests"""
    output_dir = Path("test_output")
    output_dir.mkdir(exist_ok=True)
    yield output_dir
    # Cleanup after tests
    for file in output_dir.glob("*"):
        file.unlink()
    output_dir.rmdir()
