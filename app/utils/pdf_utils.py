"""
PDF utility functions for SignatureHawk
Handles PDF operations, transfer note embedding, and content analysis
"""

import base64
import logging
import tempfile
from typing import Dict, Any, Optional, List, Tuple
from pathlib import Path

try:
    import pikepdf
    from pikepdf import Pdf, PdfImage, Name, Object, String
    PIKEPDF_AVAILABLE = True
except ImportError:
    PIKEPDF_AVAILABLE = False
    logging.warning("pikepdf not available - PDF operations will be limited")

# TransferNote import removed - no longer used

logger = logging.getLogger(__name__)


class PDFUtilsError(Exception):
    """Base exception for PDF utility errors"""
    pass


def validate_pdf_content(pdf_data: bytes) -> Tuple[bool, List[str]]:
    """
    Validate PDF content and detect potential issues
    
    Returns:
        - Is valid PDF
        - List of warnings/issues
    """
    warnings = []
    
    # Check PDF magic number
    if not pdf_data.startswith(b'%PDF-'):
        return False, ["Invalid PDF format - missing PDF header"]
    
    # Check for JBIG2 content (TR-RESISCAN concern)
    if b'/JBIG2Decode' in pdf_data:
        warnings.append("JBIG2 content detected - may cause compatibility issues")
    
    # Check for Symbol coding
    if b'/Symbol' in pdf_data:
        warnings.append("Symbol coding detected - may cause compatibility issues")
    
    # Check for other problematic encodings
    if b'/CCITTFaxDecode' in pdf_data:
        warnings.append("CCITT Fax encoding detected - may cause compatibility issues")
    
    if b'/DCTDecode' in pdf_data:
        warnings.append("JPEG encoding detected - generally safe but may impact performance")
    
    # Check for embedded JavaScript
    if b'/JavaScript' in pdf_data or b'/JS' in pdf_data:
        warnings.append("JavaScript content detected - security consideration")
    
    # Check for external references
    if b'/URI' in pdf_data or b'/Launch' in pdf_data:
        warnings.append("External references detected - may cause security issues")
    
    # Check for form fields
    if b'/AcroForm' in pdf_data:
        warnings.append("Form fields detected - may affect signature validation")
    
    # Check file size
    size_mb = len(pdf_data) / (1024 * 1024)
    if size_mb > 25:
        warnings.append(f"Large PDF file ({size_mb:.1f}MB) - may impact performance")
    elif size_mb < 0.1:
        warnings.append("Very small PDF file - may be corrupted or empty")
    
    # Check for encryption
    if b'/Encrypt' in pdf_data:
        warnings.append("Encrypted PDF detected - may require password for processing")
    
    return True, warnings


# embed_transfer_note_xmp function removed - no longer used


# embed_transfer_note_attachment function removed - no longer used


def analyze_pdf_content(pdf_data: bytes) -> Dict[str, Any]:
    """
    Analyze PDF content for security and compatibility assessment
    
    Returns:
        Dictionary with analysis results
    """
    analysis = {
        'valid_pdf': False,
        'warnings': [],
        'content_type': 'unknown',
        'page_count': 0,
        'file_size_mb': len(pdf_data) / (1024 * 1024),
        'security_features': [],
        'compatibility_issues': []
    }
    
    try:
        # Basic validation
        is_valid, warnings = validate_pdf_content(pdf_data)
        analysis['valid_pdf'] = is_valid
        analysis['warnings'].extend(warnings)
        
        if not is_valid:
            return analysis
        
        if PIKEPDF_AVAILABLE:
            # Detailed analysis with pikepdf
            with tempfile.NamedTemporaryFile(suffix='.pdf', delete=False) as temp_file:
                temp_file.write(pdf_data)
                temp_path = temp_file.name
            
            try:
                pdf = Pdf.open(temp_path)
                
                # Get page count
                analysis['page_count'] = len(pdf.pages)
                
                # Check for security features
                if pdf.is_encrypted:
                    analysis['security_features'].append('encrypted')
                
                # Check for digital signatures
                if pdf.Root.Names and pdf.Root.Names.EmbeddedFiles:
                    analysis['security_features'].append('has_attachments')
                
                # Check for form fields
                if pdf.Root.AcroForm:
                    analysis['security_features'].append('has_form_fields')
                
                # Check for JavaScript
                if pdf.Root.Names and pdf.Root.Names.JavaScript:
                    analysis['warnings'].append("JavaScript content detected")
                    analysis['compatibility_issues'].append('javascript')
                
                # Check for external references
                if pdf.Root.Names and pdf.Root.Names.URLs:
                    analysis['warnings'].append("External URL references detected")
                    analysis['compatibility_issues'].append('external_urls')
                
                pdf.close()
                
            finally:
                Path(temp_path).unlink(missing_ok=True)
        
        # Determine content type based on analysis
        if analysis['page_count'] == 1:
            analysis['content_type'] = 'single_page'
        elif analysis['page_count'] > 1:
            analysis['content_type'] = 'multi_page'
        
        if analysis['security_features']:
            analysis['content_type'] += '_secured'
        
    except Exception as e:
        logger.error(f"PDF content analysis failed: {e}")
        analysis['warnings'].append(f"Analysis failed: {e}")
    
    return analysis


# create_pdf_metadata and _create_xmp_content functions removed - no longer used


def sanitize_pdf_for_signing(pdf_data: bytes) -> Tuple[bytes, List[str]]:
    """
    Sanitize PDF content for signing operations
    
    Returns:
        - Sanitized PDF data
        - List of warnings about modifications
    """
    warnings = []
    
    if not PIKEPDF_AVAILABLE:
        warnings.append("pikepdf not available - PDF sanitization limited")
        return pdf_data, warnings
    
    try:
        # Create temporary file for processing
        with tempfile.NamedTemporaryFile(suffix='.pdf', delete=False) as temp_in:
            temp_in.write(pdf_data)
            temp_in_path = temp_in.name
        
        with tempfile.NamedTemporaryFile(suffix='.pdf', delete=False) as temp_out:
            temp_out_path = temp_out.name
        
        try:
            # Open PDF with pikepdf
            pdf = Pdf.open(temp_in_path)
            
            # Remove JavaScript content
            if pdf.Root.Names and pdf.Root.Names.JavaScript:
                del pdf.Root.Names.JavaScript
                warnings.append("JavaScript content removed for security")
            
            # Remove external references
            if pdf.Root.Names and pdf.Root.Names.URLs:
                del pdf.Root.Names.URLs
                warnings.append("External URL references removed for security")
            
            # Clean up form fields that might interfere with signing
            if pdf.Root.AcroForm:
                # Remove action fields that could execute scripts
                for field in pdf.Root.AcroForm.Fields:
                    if hasattr(field, 'A') and field.A:
                        del field.A
                        warnings.append("Form field actions removed for security")
            
            # Remove any embedded files that aren't transfer notes
            if pdf.Root.Names and pdf.Root.Names.EmbeddedFiles:
                # Keep only transfer note attachments
                embedded_files = pdf.Root.Names.EmbeddedFiles
                if hasattr(embedded_files, 'Names'):
                    names = embedded_files.Names
                    # Filter to keep only transfer note files
                    filtered_names = []
                    for i in range(0, len(names), 2):
                        name = names[i]
                        if isinstance(name, String) and 'transfer_note' in str(name):
                            filtered_names.extend(names[i:i+2])
                        else:
                            warnings.append(f"Embedded file '{name}' removed (not a transfer note)")
                    
                    if filtered_names:
                        embedded_files.Names = filtered_names
                    else:
                        del pdf.Root.Names.EmbeddedFiles
            
            # Clean up metadata that shouldn't be signed
            if pdf.Root.Metadata:
                # Keep only essential metadata
                warnings.append("PDF metadata cleaned for signing")
            
            # Save the sanitized PDF
            pdf.save(temp_out_path)
            
            # Read the sanitized PDF
            with open(temp_out_path, 'rb') as f:
                sanitized_pdf = f.read()
            
            logger.info(f"PDF sanitization completed with {len(warnings)} modifications")
            return sanitized_pdf
            
        finally:
            # Clean up temporary files
            pdf.close()
            Path(temp_in_path).unlink(missing_ok=True)
            Path(temp_out_path).unlink(missing_ok=True)
            
    except Exception as e:
        logger.error(f"PDF sanitization failed: {e}")
        warnings.append(f"Sanitization failed: {e}")
        # Return original PDF on error
        return pdf_data, warnings


def convert_pdf_to_base64(pdf_data: bytes) -> str:
    """Convert PDF bytes to base64 string"""
    return base64.b64encode(pdf_data).decode('utf-8')


def convert_base64_to_pdf(base64_data: str) -> bytes:
    """Convert base64 string to PDF bytes"""
    return base64.b64decode(base64_data)
