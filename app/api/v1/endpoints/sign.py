"""
PDF signing endpoint
This will be implemented in Phase 3
"""

import base64
import json
import time
import logging
from fastapi import APIRouter, Request, HTTPException, File, UploadFile, Form, Query, Body
from fastapi.responses import Response
from typing import Optional, Union
from app.core.config import get_settings
from app.models import SignRequest, SignResponse, ErrorResponse, PAdESProfile, DigestAlgorithm, VisibleSignature
from app.services.signer import signer_service, SignerServiceError
from app.utils.pdf_utils import validate_pdf_content, convert_base64_to_pdf, convert_pdf_to_base64
from app.models.validators import validate_file_size

router = APIRouter()
logger = logging.getLogger(__name__)

@router.post("/", 
            response_model=Union[SignResponse, dict],
            responses={
                400: {"model": ErrorResponse, "description": "Bad Request"},
                500: {"model": ErrorResponse, "description": "Internal Server Error"}
            })
async def sign_pdf(
    request: Request,
    # Query parameters
    as_format: Optional[str] = Query(None, alias="as", description="Response format: base64 or pdf"),
    
    # For multipart requests
    pdf: Optional[UploadFile] = File(None, description="PDF file to sign"),
    profile: Optional[str] = Form(None, description="PAdES profile"),
    digest: Optional[str] = Form(None, description="Digest algorithm"),
    field_name: Optional[str] = Form(None, description="Signature field name"),
    reason: Optional[str] = Form(None, description="Signing reason"),
    location: Optional[str] = Form(None, description="Signing location"),
    contact_info: Optional[str] = Form(None, description="Contact information"),
    tsa_url: Optional[str] = Form(None, description="TSA URL"),
    cert_pem: Optional[str] = Form(None, description="Certificate PEM"),
    key_pem: Optional[str] = Form(None, description="Private key PEM"),
    key_passphrase: Optional[str] = Form(None, description="Key passphrase"),
    transfer_note_organization: Optional[str] = Form(None, description="Organization name for transfer note"),
    transfer_note_statement: Optional[str] = Form(None, description="Statement that digital equals scan original"),
    transfer_note_server: Optional[str] = Form(None, description="Server name for transfer note")
) -> Union[SignResponse, dict, Response]:
    """
    Sign PDF with PAdES compliance and TR-RESISCAN alignment
    
    Supports both JSON and multipart form data as per PDR specification:
    - JSON: Content-Type: application/json with SignRequest model
    - Multipart: Content-Type: multipart/form-data with form fields
    
    Response formats:
    - Default: application/pdf (raw PDF)
    - ?as=base64 or Accept: application/json: JSON with base64 PDF
    """
    settings = get_settings()
    request_id = getattr(request.state, 'request_id', 'unknown')
    
    try:
        # Determine request type based on content-type
        content_type = request.headers.get("content-type", "")
        
        # Debug logging
        logger.info(f"Request debug: content_type='{content_type}', pdf={pdf is not None}")
        
        # Handle JSON requests
        if "application/json" in content_type:
            # Parse JSON request body
            try:
                body = await request.body()
                json_data = json.loads(body)
                sign_request = SignRequest(**json_data)
                logger.info(f"JSON request parsed successfully with pdf_b64: {sign_request.pdf_b64 is not None}")
            except Exception as e:
                logger.error(f"Failed to parse JSON request: {e}")
                raise HTTPException(status_code=400, detail=f"Invalid JSON request: {str(e)}")
        else:
            sign_request = None
        
        # Determine request type and extract parameters
        if sign_request:
            # JSON request
            if not sign_request.pdf_b64:
                raise HTTPException(status_code=400, detail="pdf_b64 is required for JSON requests")
            
            pdf_data = convert_base64_to_pdf(sign_request.pdf_b64)
            req_profile = sign_request.profile
            req_digest = sign_request.digest
            req_field_name = sign_request.field_name
            req_reason = sign_request.reason
            req_location = sign_request.location
            req_contact_info = sign_request.contact_info
            req_tsa_url = sign_request.tsa_url
            req_cert_pem = sign_request.cert_pem
            req_key_pem = sign_request.key_pem
            req_key_passphrase = sign_request.key_passphrase
            req_visible_sig = sign_request.visible
            # Legacy transfer_note field removed
            req_transfer_note_organization = sign_request.transfer_note_organization
            req_transfer_note_statement = sign_request.transfer_note_statement
            req_transfer_note_server = sign_request.transfer_note_server
            
        elif pdf:
            # Multipart request
            pdf_data = await pdf.read()
            
            # Parse form parameters with defaults
            req_profile = PAdESProfile(profile) if profile else PAdESProfile.B_LTA
            req_digest = DigestAlgorithm(digest) if digest else DigestAlgorithm.SHA512
            req_field_name = field_name or "Signature1"
            req_reason = reason
            req_location = location
            req_contact_info = contact_info
            req_tsa_url = tsa_url
            req_cert_pem = cert_pem
            req_key_pem = key_pem
            req_key_passphrase = key_passphrase
            req_transfer_note_organization = transfer_note_organization
            req_transfer_note_statement = transfer_note_statement
            req_transfer_note_server = transfer_note_server
            # Parse visible signature from form fields
            req_visible_sig = None
            
            # Check if any visible signature fields are provided
            visible_fields = [
                'visible_position', 'visible_margin', 'visible_image_path', 'visible_custom_text',
                'visible_page', 'visible_rect_x1', 'visible_rect_y1', 'visible_rect_x2', 'visible_rect_y2',
                'visible_text', 'visible_font_size', 'visible_text_color', 'visible_background_color',
                'visible_border_width', 'visible_border_color'
            ]
            
            # Get form data for visible signature fields
            form_data = {}
            try:
                form_data = await request.form()
            except Exception as e:
                logger.warning(f"Could not parse form data: {e}")
            
            if any([form_data.get(field) for field in visible_fields]):
                # New position-based fields
                visible_position = form_data.get('visible_position', 'bottom-right')
                visible_margin = float(form_data.get('visible_margin', 20.0))
                visible_image_path = form_data.get('visible_image_path')
                visible_custom_text = form_data.get('visible_custom_text')
                
                # Legacy fields for backward compatibility
                visible_page = form_data.get('visible_page')
                visible_rect_x1 = form_data.get('visible_rect_x1')
                visible_rect_y1 = form_data.get('visible_rect_y1')
                visible_rect_x2 = form_data.get('visible_rect_x2')
                visible_rect_y2 = form_data.get('visible_rect_y2')
                visible_text = form_data.get('visible_text')
                
                # Enhanced visible signature fields
                visible_font_size = float(form_data.get('visible_font_size', 10.0))
                visible_text_color = form_data.get('visible_text_color', '#000000')
                visible_background_color = form_data.get('visible_background_color')
                visible_border_width = float(form_data.get('visible_border_width', 1.0))
                visible_border_color = form_data.get('visible_border_color', '#000000')
                
                # Create VisibleSignature object with new fields
                req_visible_sig = VisibleSignature(
                    position=visible_position,
                    margin=visible_margin,
                    image_path=visible_image_path,
                    custom_text=visible_custom_text,
                    # Legacy fields (deprecated)
                    page=int(visible_page) if visible_page else None,
                    rect=None,  # Will be set below if coordinates provided
                    # Appearance fields
                    font_size=visible_font_size,
                    text_color=visible_text_color,
                    background_color=visible_background_color,
                    border_width=visible_border_width,
                    border_color=visible_border_color
                )
                
                # Handle legacy rect coordinates if provided
                if all([visible_rect_x1, visible_rect_y1, visible_rect_x2, visible_rect_y2]):
                    req_visible_sig.rect = [
                        float(visible_rect_x1), float(visible_rect_y1),
                        float(visible_rect_x2), float(visible_rect_y2)
                    ]
                    logger.warning("Legacy rect coordinates detected - consider using position and margin instead")
                
                logger.info(f"Visible signature configured: position={visible_position}, margin={visible_margin}, image={visible_image_path is not None}")
            
            # Legacy transfer note parsing removed - use simple fields instead
            
        else:
            raise HTTPException(status_code=400, detail="Either JSON request body or PDF file is required")
        
        # Validate PDF content
        is_valid, pdf_warnings = validate_pdf_content(pdf_data)
        if not is_valid:
            raise HTTPException(status_code=400, detail=f"Invalid PDF: {'; '.join(pdf_warnings)}")
        
        # Validate file size
        file_size_valid, file_size_message = validate_file_size(pdf_data, settings.MAX_UPLOAD_MB)
        if not file_size_valid:
            raise HTTPException(status_code=400, detail=file_size_message)
        
        # Log file size information
        file_size_mb = len(pdf_data) / (1024 * 1024)
        logger.info(f"Processing PDF: {file_size_mb:.2f}MB, size validation: {file_size_message}")
        
        # Perform PDF signing
        signing_result = await signer_service.sign_pdf(
            pdf_data=pdf_data,
            profile=req_profile,
            digest_algo=req_digest,
            cert_pem=req_cert_pem,
            key_pem=req_key_pem,
            key_passphrase=req_key_passphrase,
            visible_sig=req_visible_sig,
            tsa_url=req_tsa_url,
            reason=req_reason,
            location=req_location,
            contact_info=req_contact_info,
            field_name=req_field_name,
            transfer_note_organization=req_transfer_note_organization,
            transfer_note_statement=req_transfer_note_statement,
            transfer_note_server=req_transfer_note_server
        )
        
        # Combine warnings
        all_warnings = pdf_warnings + signing_result['warnings']
        
        # Determine response format
        content_type = request.headers.get("accept", "")
        return_as_json = (as_format == "base64") or ("application/json" in content_type)
        
        if return_as_json:
            # Return JSON response with base64 PDF
            return SignResponse(
                profile_requested=signing_result['profile_requested'],
                profile_effective=signing_result['profile_effective'],
                signer_subject=signing_result['signer_subject'],
                warnings=all_warnings,
                pdf_b64=convert_pdf_to_base64(signing_result['signed_pdf'])
            )
        else:
            # Return raw PDF
            return Response(
                content=signing_result['signed_pdf'],
                media_type="application/pdf",
                headers={
                    "Content-Disposition": "attachment; filename=signed.pdf",
                    "X-Profile-Requested": signing_result['profile_requested'],
                    "X-Profile-Effective": signing_result['profile_effective'],
                    "X-Signer-Subject": signing_result['signer_subject'],
                    "X-Warnings": "; ".join(all_warnings) if all_warnings else "",
                    "X-Request-ID": request_id
                }
            )
            
    except SignerServiceError as e:
        logger.error(f"Signing service error: {e}")
        raise HTTPException(status_code=500, detail=f"Signing failed: {str(e)}")
    
    except ValueError as e:
        logger.error(f"Validation error: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    
    except Exception as e:
        import traceback
        tb = traceback.format_exc()
        logger.error(f"Unexpected error in sign endpoint: {e}\nTraceback: {tb}")
        raise HTTPException(status_code=500, detail=f"Internal server error: {str(e)}")
