"""
Core PDF signing service for SignatureHawk
Implements PDF signing using pyHanko with PAdES compliance
"""

# Enable hybrid cross-references for complex PDFs BEFORE importing pyHanko
import os
os.environ['PYHANKO_HYBRID_XREFS'] = '1'

import logging
import tempfile
import asyncio
from typing import Optional, Tuple, Dict, Any, Union
from pathlib import Path
from contextlib import contextmanager

from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from asn1crypto import pem
from asn1crypto import x509 as asn1x509

from pyhanko.sign import SimpleSigner, PdfSigner, PdfSignatureMetadata
from pyhanko.sign.fields import SigSeedSubFilter, SigFieldSpec, VisibleSigSettings
from pyhanko.sign.timestamps import HTTPTimeStamper
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.keys import load_private_key_from_pemder_data
from pyhanko.sign.general import get_pyca_cryptography_hash
from pyhanko.sign.validation import ValidationContext

from app.core.config import get_settings
from app.models import PAdESProfile, DigestAlgorithm, VisibleSignature
from app.models.validators import (
    validate_pem_certificate,
    validate_pem_private_key,
    extract_certificate_subject
)
from app.services.tsa_trust import TSATrustManager

logger = logging.getLogger(__name__)


class SignerServiceError(Exception):
    """Base exception for signer service errors"""
    pass


class CertificateError(SignerServiceError):
    """Certificate-related errors"""
    pass


class KeyError(SignerServiceError):
    """Private key-related errors"""
    pass


class SigningError(SignerServiceError):
    """PDF signing errors"""
    pass


class SignerService:
    """
    Core PDF signing service using pyHanko
    
    Supports:
    - PAdES profiles (B-B, B-T, B-LT, B-LTA)
    - Multiple digest algorithms (SHA-256, SHA-384, SHA-512)
    - Visible signatures with positioning
    - TR-RESISCAN transfer note embedding
    - Graceful degradation when TSA/OCSP unavailable
    """
    
    def __init__(self):
        self.settings = get_settings()
        self._signer: Optional[SimpleSigner] = None
        self._certificate: Optional[x509.Certificate] = None
        self._private_key: Optional[Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey]] = None
        self._cert_chain: Optional[list] = None
        self._tsa_trust_initialized: bool = False
    
    async def _ensure_tsa_trust_initialized(self, tsa_url: Optional[str] = None) -> bool:
        """Ensure TSA trust is initialized for the given TSA URL"""
        if self._tsa_trust_initialized:
            return True
            
        try:
            effective_tsa_url = tsa_url or self.settings.TSA_URL
            if not effective_tsa_url:
                logger.warning("No TSA URL configured, skipping trust initialization")
                return False
                
            logger.info(f"Initializing TSA trust for: {effective_tsa_url}")
            
            # Use TSA trust manager to build trust
            trust_dir = self.settings.TRUST_ANCHORS_DIR or "/trust"
            async with TSATrustManager(trust_dir) as trust_manager:
                results = await trust_manager.build_trust_for_providers([effective_tsa_url])
                
                success = results.get(effective_tsa_url, False)
                if success:
                    logger.info(f"TSA trust successfully initialized for {effective_tsa_url}")
                    self._tsa_trust_initialized = True
                    return True
                else:
                    logger.warning(f"Failed to initialize TSA trust for {effective_tsa_url}")
                    return False
                    
        except Exception as e:
            logger.error(f"Error initializing TSA trust: {e}")
            return False
        
    def _mask_sensitive_data(self, data: str, mask_char: str = "*") -> str:
        """Mask sensitive data in logs"""
        if not data or len(data) < 10:
            return mask_char * len(data)
        
        # Show first and last few characters, mask the middle
        visible_start = data[:4]
        visible_end = data[-4:]
        masked_middle = mask_char * (len(data) - 8)
        return f"{visible_start}{masked_middle}{visible_end}"
    
    def _load_certificate_from_file(self, cert_path: str) -> x509.Certificate:
        """Load certificate from file path"""
        try:
            if not os.path.exists(cert_path):
                raise CertificateError(f"Certificate file not found: {cert_path}")
            
            with open(cert_path, 'rb') as f:
                cert_data = f.read()
            
            cert = x509.load_pem_x509_certificate(cert_data)
            logger.info(f"Loaded certificate from file: {cert_path}")
            return cert
            
        except Exception as e:
            logger.error(f"Failed to load certificate from {cert_path}: {e}")
            raise CertificateError(f"Certificate loading failed: {e}")
    
    def _load_private_key_from_file(self, key_path: str, passphrase: Optional[str] = None) -> Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey]:
        """Load private key from file path"""
        try:
            if not os.path.exists(key_path):
                raise KeyError(f"Private key file not found: {key_path}")
            
            with open(key_path, 'rb') as f:
                key_data = f.read()
            
            # Load passphrase from file if specified
            if passphrase is None and self.settings.KEY_PASSPHRASE_FILE:
                passphrase_path = self.settings.KEY_PASSPHRASE_FILE
                if os.path.exists(passphrase_path):
                    with open(passphrase_path, 'r') as f:
                        passphrase = f.read().strip()
            
            key = load_pem_private_key(key_data, password=passphrase.encode() if passphrase else None)
            logger.info(f"Loaded private key from file: {key_path}")
            return key
            
        except Exception as e:
            logger.error(f"Failed to load private key from {key_path}: {e}")
            raise KeyError(f"Private key loading failed: {e}")
    
    def _load_certificate_chain(self, chain_path: Optional[str] = None) -> list:
        """Load certificate chain from file"""
        chain = []
        
        if chain_path and os.path.exists(chain_path):
            try:
                with open(chain_path, 'rb') as f:
                    chain_data = f.read()
                
                # Parse PEM chain (multiple certificates)
                chain_parts = chain_data.split(b'-----BEGIN CERTIFICATE-----')
                for part in chain_parts[1:]:  # Skip first empty part
                    if part.strip():
                        cert_data = b'-----BEGIN CERTIFICATE-----' + part
                        cert = x509.load_pem_x509_certificate(cert_data)
                        chain.append(cert)
                
                logger.info(f"Loaded {len(chain)} intermediate certificates from chain file")
                
            except Exception as e:
                logger.warning(f"Failed to load certificate chain from {chain_path}: {e}")
        
        return chain
    
    def _load_root_certificate(self) -> Optional[x509.Certificate]:
        """Load root CA certificate"""
        try:
            root_path = "/keys/root.pem"
            if os.path.exists(root_path):
                with open(root_path, 'rb') as f:
                    cert_data = f.read()
                
                cert = x509.load_pem_x509_certificate(cert_data)
                logger.info(f"Loaded root CA certificate: {extract_certificate_subject(cert_data.decode())}")
                return cert
            else:
                logger.warning("Root CA certificate not found")
                return None
                
        except Exception as e:
            logger.warning(f"Failed to load root CA certificate: {e}")
            return None
    
    def _validate_certificate_key_pair(self, cert: x509.Certificate, key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey]) -> bool:
        """Validate that certificate and private key form a valid pair"""
        try:
            # Extract public key from certificate
            cert_pubkey = cert.public_key()
            
            # Extract public key from private key
            key_pubkey = key.public_key()
            
            # Compare public keys
            if cert_pubkey.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ) != key_pubkey.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ):
                return False
            
            # Enhanced key strength validation with detailed error messages
            if isinstance(key, rsa.RSAPrivateKey):
                key_size = key.key_size
                if key_size < 2048:
                    error_msg = f"RSA key size {key_size} bits is insufficient for PAdES compliance. Minimum required: 2048 bits."
                    logger.error(error_msg)
                    raise KeyError(error_msg)
                elif key_size < 3072:
                    logger.warning(f"RSA key size {key_size} bits meets minimum requirements but consider upgrading to 3072+ bits for enhanced security")
                else:
                    logger.info(f"RSA key size {key_size} bits is excellent for PAdES compliance")
            
            elif isinstance(key, ec.EllipticCurvePrivateKey):
                curve_name = key.curve.name
                if curve_name in ['secp256r1', 'P-256']:
                    logger.info(f"ECDSA curve {curve_name} meets PAdES requirements (P-256 equivalent)")
                elif curve_name in ['secp384r1', 'P-384']:
                    logger.info(f"ECDSA curve {curve_name} exceeds PAdES requirements (P-384)")
                elif curve_name in ['secp521r1', 'P-521']:
                    logger.info(f"ECDSA curve {curve_name} exceeds PAdES requirements (P-521)")
                else:
                    error_msg = f"ECDSA curve {curve_name} is not recommended for PAdES. Use P-256, P-384, or P-521 curves."
                    logger.error(error_msg)
                    raise KeyError(error_msg)
            else:
                error_msg = f"Unsupported key type: {type(key).__name__}. Only RSA and ECDSA keys are supported for PAdES."
                logger.error(error_msg)
                raise KeyError(error_msg)
            
            return True
            
        except Exception as e:
            logger.error(f"Certificate-key pair validation failed: {e}")
            raise  # Re-raise the exception to preserve the specific error type
    
    def _validate_signing_certificate(self, cert: x509.Certificate) -> Tuple[bool, Optional[str]]:
        """Validate that certificate is suitable for signing
        
        Returns:
            Tuple of (is_valid, error_message)
        """
        try:
            # Check if certificate is expired
            from datetime import datetime, timezone
            now = datetime.now(timezone.utc)
            
            if cert.not_valid_after_utc < now:
                return False, f"Certificate expired on {cert.not_valid_after_utc}"
            
            if cert.not_valid_before_utc > now:
                return False, f"Certificate not yet valid (starts {cert.not_valid_before_utc})"
            
            # Check key usage for digital signature
            try:
                key_usage = cert.extensions.get_extension_for_oid(
                    x509.oid.ExtensionOID.KEY_USAGE
                ).value
                
                if not key_usage.digital_signature:
                    return False, "Certificate does not have digital signature capability"
                    
            except x509.ExtensionNotFound:
                # If no key usage extension, we can proceed (not ideal but allowed)
                logger.warning("Certificate has no key usage extension")
            
            # Check if it's a CA certificate being used for signing
            try:
                basic_constraints = cert.extensions.get_extension_for_oid(
                    x509.oid.ExtensionOID.BASIC_CONSTRAINTS
                ).value
                
                if basic_constraints.ca:
                    logger.warning("Using a CA certificate for document signing")
                    
            except x509.ExtensionNotFound:
                pass  # No basic constraints is fine
            
            return True, None
            
        except Exception as e:
            return False, f"Certificate validation error: {e}"
    
    def _create_signer(self, cert_pem: Optional[str] = None, key_pem: Optional[str] = None, 
                       key_passphrase: Optional[str] = None) -> SimpleSigner:
        """Create pyHanko signer from PEM data or file paths with validation"""
        
        # Determine source of certificate and key
        if cert_pem and key_pem:
            # Use PEM strings from request
            logger.info("Using certificate and key from request")
            cert = x509.load_pem_x509_certificate(cert_pem.encode())
            
            # Validate certificate for signing
            is_valid, error_msg = self._validate_signing_certificate(cert)
            if not is_valid:
                raise CertificateError(f"Certificate validation failed: {error_msg}")
            
            key = load_pem_private_key(key_pem.encode(), password=key_passphrase.encode() if key_passphrase else None)
            chain = []
            
        else:
            # Use file paths from configuration
            logger.info("Using certificate and key from configuration files")
            
            if not self.settings.CERT_PEM_PATH or not self.settings.KEY_PEM_PATH:
                raise SignerServiceError("Certificate and key paths not configured")
            
            # Load your new certificate structure
            cert = self._load_certificate_from_file(self.settings.CERT_PEM_PATH)  # Your leaf certificate
            key = self._load_private_key_from_file(self.settings.KEY_PEM_PATH, key_passphrase)
            chain = self._load_certificate_chain(self.settings.CHAIN_PEM_PATH)  # Intermediate certificate
        
        # Validate certificate-key pair
        if not self._validate_certificate_key_pair(cert, key):
            raise SignerServiceError("Invalid certificate-key pair")
        
        # Store for later use
        self._certificate = cert
        self._private_key = key
        self._cert_chain = chain
        
        # Create pyHanko signer with proper certificate format
        try:
            # Convert certificate to ASN1 format for pyHanko compatibility
            cert_der = cert.public_bytes(serialization.Encoding.DER)
            asn1_cert = asn1x509.Certificate.load(cert_der)
            
            # Convert key to proper format for pyHanko
            asn1_key = load_private_key_from_pemder_data(
                key.private_bytes(
                    encoding=serialization.Encoding.DER,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                ), 
                None
            )
            
            # Convert chain certificates to ASN.1 format if present
            asn1_chain = None
            if chain:
                asn1_chain = []
                for chain_cert in chain:
                    chain_der = chain_cert.public_bytes(serialization.Encoding.DER)
                    asn1_chain_cert = asn1x509.Certificate.load(chain_der)
                    asn1_chain.append(asn1_chain_cert)
            
            signer = SimpleSigner(
                signing_cert=asn1_cert,
                signing_key=asn1_key,
                cert_registry=asn1_chain
            )
            
            logger.info(f"Created signer with certificate: {extract_certificate_subject(cert.public_bytes(serialization.Encoding.PEM).decode())}")
            return signer
            
        except Exception as e:
            logger.error(f"Failed to create pyHanko signer: {e}")
            raise SignerServiceError(f"Signer creation failed: {e}")
    
    def _get_digest_algorithm(self, digest_algo: DigestAlgorithm) -> hashes.HashAlgorithm:
        """Convert digest algorithm string to cryptography hash algorithm"""
        digest_map = {
            DigestAlgorithm.SHA256: hashes.SHA256(),
            DigestAlgorithm.SHA384: hashes.SHA384(),
            DigestAlgorithm.SHA512: hashes.SHA512()
        }
        return digest_map[digest_algo]
    
    def _create_pdf_signature_metadata(self, profile: PAdESProfile, digest_algo: DigestAlgorithm,
                                        visible_sig: Optional[VisibleSignature] = None, 
                                        validation_context: Optional[ValidationContext] = None,
                                        reason: Optional[str] = None, location: Optional[str] = None,
                                        contact_info: Optional[str] = None, field_name: str = "Signature1",
                                        transfer_note_org: Optional[str] = None,
                                        transfer_note_statement: Optional[str] = None,
                                        transfer_note_server: Optional[str] = None) -> PdfSignatureMetadata:
        """Create pyHanko PdfSignatureMetadata with PAdES configuration"""
        
        # Determine if we need LTV embedding
        embed_validation_info = profile in [PAdESProfile.B_LT, PAdESProfile.B_LTA]
        use_pades_lta = profile == PAdESProfile.B_LTA
        
        # ENHANCE REASON/LOCATION/CONTACT with transfer note information if available
        enhanced_reason = reason
        enhanced_location = location
        enhanced_contact = contact_info
        
        # Use transfer note fields if provided
        if transfer_note_org or transfer_note_statement or transfer_note_server:
            # Build enhanced signature metadata with transfer note fields
            
            # Organization goes into contact info
            if transfer_note_org:
                if enhanced_contact:
                    enhanced_contact += f" | Org: {transfer_note_org}"
                else:
                    enhanced_contact = f"Org: {transfer_note_org}"
            
            # Statement goes into reason
            if transfer_note_statement:
                if enhanced_reason:
                    enhanced_reason += f" | {transfer_note_statement}"
                else:
                    enhanced_reason = transfer_note_statement
            
            # Server goes into location
            if transfer_note_server:
                if enhanced_location:
                    enhanced_location += f" | Server: {transfer_note_server}"
                else:
                    enhanced_location = f"Server: {transfer_note_server}"
            
            logger.info(f"Enhanced signature metadata with transfer note fields: reason='{enhanced_reason}', location='{enhanced_location}', contact='{enhanced_contact}'")
        
        # Create the metadata
        metadata = PdfSignatureMetadata(
            field_name=field_name,
            subfilter=SigSeedSubFilter.PADES,
            reason=enhanced_reason,
            location=enhanced_location,
            contact_info=enhanced_contact,
            md_algorithm=digest_algo.value,
            embed_validation_info=embed_validation_info,
            use_pades_lta=use_pades_lta,
            validation_context=validation_context if profile in [PAdESProfile.B_LT, PAdESProfile.B_LTA] else None
        )
        
        # Enhanced visible signature configuration
        if visible_sig:
            logger.info(f"Enhanced visible signature configuration: page={visible_sig.page}, rect={visible_sig.rect}, custom_text='{visible_sig.custom_text}'")
        
        logger.info(f"Created signature metadata: field={field_name}, profile={profile.value}, embed_ltv={embed_validation_info}")
        return metadata
    

    
    async def _perform_pdf_signing(self, pdf_data: bytes, profile: PAdESProfile, digest_algo: DigestAlgorithm,
                             visible_sig: Optional[VisibleSignature] = None, 
                             tsa_timestamper: Optional[HTTPTimeStamper] = None,
                             validation_context: Optional[ValidationContext] = None,
                             reason: Optional[str] = None, location: Optional[str] = None,
                             contact_info: Optional[str] = None, field_name: str = "Signature1",
                             transfer_note_org: Optional[str] = None,
                             transfer_note_statement: Optional[str] = None,
                             transfer_note_server: Optional[str] = None) -> Tuple[bytes, PAdESProfile, list]:
        """
        Perform actual PDF signing using pyHanko with graceful degradation
        
        Returns:
            Tuple of (signed_pdf_data, effective_profile, warnings)
        """
        
        try:
            # PDF is already cleaned and transfer notes are already embedded
            # Just proceed with signing using pyHanko
            
            # Create temporary files for PDF processing
            with tempfile.NamedTemporaryFile(suffix='.pdf', delete=False) as output_file:
                output_file_path = output_file.name
            
            try:
                # Create temporary file for input PDF
                with tempfile.NamedTemporaryFile(suffix='.pdf', delete=False) as input_file:
                    input_file_path = input_file.name
                
                # Write the prepared PDF to temporary file
                with open(input_file_path, 'wb') as input_stream:
                    input_stream.write(pdf_data)
                
                # Read the prepared PDF
                with open(input_file_path, 'rb') as pdf_file:
                    pdf_reader = PdfFileReader(pdf_file)
                    
                    # Create PDF writer for signing
                    pdf_writer = IncrementalPdfFileWriter(pdf_file)
                    
                    # Create signature metadata
                    signature_meta = self._create_pdf_signature_metadata(
                        profile, digest_algo, visible_sig, validation_context, reason, location, contact_info, field_name,
                        transfer_note_org, transfer_note_statement, transfer_note_server
                    )
                    
                    # Enhanced visible signature implementation with size control
                    sig_field_spec = None
                    if visible_sig:
                        # Get page dimensions for positioning
                        page = pdf_reader.root['/Pages']['/Kids'][0]  # First page
                        media_box = page['/MediaBox']
                        page_width = float(media_box[2])  # Width
                        page_height = float(media_box[3])  # Height
                        
                        # Calculate signature position with custom sizing
                        sig_rect = self._calculate_signature_position(visible_sig, page_width, page_height)
                        
                        # Create signature field specification with pyHanko's default appearance
                        sig_field_spec = SigFieldSpec(
                            sig_field_name=field_name,
                            on_page=0,  # Always first page for now
                            box=sig_rect  # Use calculated position with custom size
                        )
                        
                        logger.info(f"Enhanced visible signature field prepared: position={visible_sig.position}, margin={visible_sig.margin}")
                        logger.info(f"Signature size: {sig_rect[2]-sig_rect[0]:.0f}x{sig_rect[3]-sig_rect[1]:.0f} points")
                        logger.info(f"Using pyHanko's default visible signature appearance with custom sizing")
                    
                    # Initialize tracking variables
                    effective_profile = profile
                    signing_warnings = []
                    
                    # Create PdfSigner instance for proper async/sync handling
                    pdf_signer = PdfSigner(
                        signature_meta,
                        signer=self._signer,
                        timestamper=tsa_timestamper if profile in [PAdESProfile.B_T, PAdESProfile.B_LTA] else None,
                        new_field_spec=sig_field_spec if visible_sig else None
                    )
                    
                    # Perform the signing using PdfSigner with asyncio.to_thread to avoid event loop conflicts
                    
                    # For B-LTA, wrap in try/catch to handle LTV embedding failures with enhanced error detection
                    if profile == PAdESProfile.B_LTA:
                        try:
                            # Use asyncio.to_thread for synchronous PDF signing
                            await asyncio.to_thread(
                                self._execute_pdf_signing,
                                pdf_signer, 
                                pdf_writer,
                                output_file_path
                            )
                        except Exception as e:
                            error_str = str(e).lower()
                            
                            # Enhanced error pattern detection for B-LTA to B-T fallback
                            ltv_failure_patterns = [
                                "invalid literal for int() with base 10: ''",  # FreeTSA malformed certificate
                                "no issuer matching",  # Trust anchor not found
                                "certificate verification failed",  # General cert validation failure
                                "validation context",  # ValidationContext issues
                                "ltv",  # Any LTV-related error
                                "revocation",  # OCSP/CRL issues
                                "trust anchor",  # Trust anchor issues
                                "certificate chain",  # Chain building issues
                                "tsa certificate",  # TSA cert issues
                                "timestamp verification",  # TSA verification issues
                                "asn1 decode error",  # Certificate parsing issues
                                "malformed certificate",  # Cert format issues
                                "certificate not trusted",  # Trust issues
                                "unable to get local issuer certificate",  # OpenSSL trust issue
                            ]
                            
                            # Check if this is an LTV-related failure
                            is_ltv_failure = any(pattern in error_str for pattern in ltv_failure_patterns)
                            
                            if is_ltv_failure:
                                logger.warning(f"LTV embedding failed, attempting B-T fallback: {e}")
                                logger.info(f"Error pattern matched for LTV failure: {error_str[:100]}...")
                                
                                # Need to recreate the PDF writer and signer for B-T (no LTV)
                                with open(input_file_path, 'rb') as pdf_file:
                                    pdf_reader_fallback = PdfFileReader(pdf_file)
                                    pdf_writer_fallback = IncrementalPdfFileWriter(pdf_file)
                                    
                                    # Update signature metadata for B-T (no LTV validation)
                                    signature_meta_fallback = self._create_pdf_signature_metadata(
                                        PAdESProfile.B_T, digest_algo, visible_sig, None,  # No validation context
                                        reason, location, contact_info, field_name,
                                        transfer_note_org, transfer_note_statement, transfer_note_server
                                    )
                                    
                                    # Create new PdfSigner for B-T profile
                                    pdf_signer_fallback = PdfSigner(
                                        signature_meta_fallback,
                                        signer=self._signer,
                                        timestamper=tsa_timestamper,  # Keep TSA for B-T
                                        new_field_spec=sig_field_spec if visible_sig else None
                                    )
                                    
                                    # Sign with B-T profile instead using asyncio.to_thread
                                    await asyncio.to_thread(
                                        self._execute_pdf_signing,
                                        pdf_signer_fallback,
                                        pdf_writer_fallback,
                                        output_file_path
                                    )
                                
                                # Update effective profile and add warning
                                effective_profile = PAdESProfile.B_T
                                signing_warnings.append(f"LTV embedding failed ({e.__class__.__name__}), automatically degraded to B-T profile")
                                logger.info("Successfully recovered with B-T profile after LTV failure")
                            else:
                                # Re-raise exceptions that aren't LTV-related
                                logger.error(f"Non-LTV signing error, re-raising: {e}")
                                raise
                    else:
                        # For non-B-LTA profiles, sign normally using asyncio.to_thread with TSA fallback
                        try:
                            await asyncio.to_thread(
                                self._execute_pdf_signing,
                                pdf_signer,
                                pdf_writer,
                                output_file_path
                            )
                        except Exception as e:
                            error_str = str(e).lower()
                            
                            # For B-T profiles, handle TSA failures by falling back to B-B
                            if profile == PAdESProfile.B_T:
                                tsa_failure_patterns = [
                                    "timestamp",  # Any timestamp-related error
                                    "tsa",  # TSA-related errors
                                    "connection",  # Network connection issues
                                    "timeout",  # Request timeout
                                    "http",  # HTTP errors
                                    "ssl",  # SSL/TLS errors
                                    "certificate verify failed",  # SSL cert verification
                                    "name resolution",  # DNS issues
                                    "server error",  # Server-side errors
                                    "bad response",  # Malformed TSA response
                                ]
                                
                                is_tsa_failure = any(pattern in error_str for pattern in tsa_failure_patterns)
                                
                                if is_tsa_failure:
                                    logger.warning(f"TSA failure for B-T profile, attempting B-B fallback: {e}")
                                    
                                    # Recreate without timestamper for B-B
                                    with open(input_file_path, 'rb') as pdf_file:
                                        pdf_reader_fallback = PdfFileReader(pdf_file)
                                        pdf_writer_fallback = IncrementalPdfFileWriter(pdf_file)
                                        
                                        # Update signature metadata for B-B (no TSA, no LTV)
                                        signature_meta_fallback = self._create_pdf_signature_metadata(
                                            PAdESProfile.B_B, digest_algo, visible_sig, None,
                                            reason, location, contact_info, field_name,
                                            transfer_note_org, transfer_note_statement, transfer_note_server
                                        )
                                        
                                        # Create new PdfSigner for B-B profile (no timestamper)
                                        pdf_signer_fallback = PdfSigner(
                                            signature_meta_fallback,
                                            signer=self._signer,
                                            timestamper=None,  # No TSA for B-B
                                            new_field_spec=sig_field_spec if visible_sig else None
                                        )
                                        
                                        # Sign with B-B profile instead
                                        await asyncio.to_thread(
                                            self._execute_pdf_signing,
                                            pdf_signer_fallback,
                                            pdf_writer_fallback,
                                            output_file_path
                                        )
                                    
                                    # Update effective profile and add warning
                                    effective_profile = PAdESProfile.B_B
                                    signing_warnings.append(f"TSA failure ({e.__class__.__name__}), automatically degraded to B-B profile")
                                    logger.info("Successfully recovered with B-B profile after TSA failure")
                                else:
                                    # Re-raise non-TSA exceptions for B-T
                                    logger.error(f"Non-TSA signing error for B-T, re-raising: {e}")
                                    raise
                            else:
                                # For B-B and B-LT profiles, re-raise exceptions as-is
                                logger.error(f"Signing error for {profile.value} profile: {e}")
                                raise
                
                # Read the signed PDF
                with open(output_file_path, 'rb') as signed_file:
                    signed_pdf_data = signed_file.read()
                
                logger.info(f"PDF signing successful: input_size={len(pdf_data)}, output_size={len(signed_pdf_data)}, effective_profile={effective_profile.value}")
                return signed_pdf_data, effective_profile, signing_warnings
                
            finally:
                # Clean up temporary files with retry for Windows file locking
                import time
                for file_path in [input_file_path, output_file_path]:
                    for attempt in range(3):
                        try:
                            Path(file_path).unlink(missing_ok=True)
                            break
                        except (PermissionError, OSError) as e:
                            if attempt < 2:
                                time.sleep(0.1)  # Brief delay before retry
                            else:
                                logger.warning(f"Could not cleanup temp file {file_path}: {e}")
                
        except Exception as e:
            logger.error(f"PDF signing failed: {e}")
            raise SigningError(f"PDF signing operation failed: {e}")
    
    def _clean_pdf_for_signing(self, pdf_data: bytes) -> bytes:
        """
        Clean PDF for signing by removing hybrid cross-reference sections
        
        This method prepares the PDF for pyHanko signing without losing content
        """
        try:
            import pikepdf
            from io import BytesIO
            
            # Load PDF with pikepdf to clean it
            pdf_stream = BytesIO(pdf_data)
            pdf_doc = pikepdf.open(pdf_stream)
            
            # Save cleaned PDF to temporary file
            with tempfile.NamedTemporaryFile(suffix='.pdf', delete=False) as cleaned_file:
                cleaned_file_path = cleaned_file.name
            
            pdf_doc.save(cleaned_file_path)
            pdf_doc.close()
            
            # Read the cleaned PDF
            with open(cleaned_file_path, 'rb') as cleaned_file:
                cleaned_pdf_data = cleaned_file.read()
            
            # Clean up temporary file
            Path(cleaned_file_path).unlink(missing_ok=True)
            
            logger.info(f"PDF cleaned for signing: input_size={len(pdf_data)}, cleaned_size={len(cleaned_pdf_data)}")
            return cleaned_pdf_data
            
        except Exception as e:
            logger.warning(f"Failed to clean PDF for signing: {e}, using original")
            return pdf_data
    
    # _embed_transfer_note_pdf_info method removed - no longer used
    
    # _embed_transfer_note method removed - no longer used
    
    def _create_tsa_timestamper(self, tsa_url: Optional[str] = None) -> Optional[HTTPTimeStamper]:
        """Create TSA timestamper with proper timeout configuration"""
        url = tsa_url or self.settings.TSA_URL
        
        try:
            # Note: pyHanko HTTPTimeStamper doesn't support cert_req parameter directly
            # Certificate inclusion is handled by the TSA server configuration and
            # our validation context should have the TSA certificates loaded
            timestamper = HTTPTimeStamper(
                url,
                timeout=30,      # Reasonable timeout for TSA requests
                https=url.startswith('https://')  # Enforce HTTPS if URL uses it
            )
            logger.info(f"TSA timestamper created for: {url} (timeout=30s)")
            return timestamper
            
        except Exception as e:
            logger.warning(f"Failed to create TSA timestamper for {url}: {e}")
            return None
    
    def _create_validation_context(self, tsa_url: Optional[str] = None) -> Optional[ValidationContext]:
        """Create validation context for LTV profiles dynamically based on TSA URL with comprehensive debugging"""
        try:
            effective_tsa_url = tsa_url or self.settings.TSA_URL
            logger.info(f"Creating validation context for TSA: {effective_tsa_url}")
            
            # Load root CA as trust anchor
            root_cert = self._load_root_certificate()
            trust_roots = []
            
            if not root_cert:
                logger.warning("Root CA not available, falling back to development mode")
                # Fallback: use leaf certificate as trust root (development mode)
                if self._certificate:
                    cert_der = self._certificate.public_bytes(serialization.Encoding.DER)
                    trust_root = asn1x509.Certificate.load(cert_der)
                    trust_roots = [trust_root]
                    logger.warning(f"Using leaf certificate as trust root: Subject={trust_root.subject.human_friendly}")
                else:
                    logger.error("No certificate available for trust root")
                    return None
            else:
                # Use proper root CA as trust anchor
                root_der = root_cert.public_bytes(serialization.Encoding.DER)
                trust_root = asn1x509.Certificate.load(root_der)
                trust_roots = [trust_root]
                logger.info(f"Using root CA as trust anchor: Subject={trust_root.subject.human_friendly}")
                logger.debug(f"Root CA Issuer: {trust_root.issuer.human_friendly}")
            
            # Add intermediate certificates if available
            other_certs = []
            if self._cert_chain:
                logger.info(f"Adding {len(self._cert_chain)} intermediate certificates to other_certs")
                for i, chain_cert in enumerate(self._cert_chain):
                    try:
                        chain_der = chain_cert.public_bytes(serialization.Encoding.DER)
                        chain_asn1 = asn1x509.Certificate.load(chain_der)
                        other_certs.append(chain_asn1)
                        logger.info(f"Added intermediate cert {i}: Subject={chain_asn1.subject.human_friendly}")
                        logger.debug(f"Intermediate cert {i} Issuer: {chain_asn1.issuer.human_friendly}")
                    except Exception as e:
                        logger.warning(f"Failed to convert chain certificate {i}: {e}")
            else:
                logger.info("No intermediate certificates available")
            
            # Dynamically load TSA certificates based on the TSA URL being used
            logger.info(f"Loading TSA certificates for URL: {effective_tsa_url}")
            tsa_certs = self._load_tsa_certificates_for_url(effective_tsa_url)
            
            if tsa_certs:
                logger.info(f"Processing {len(tsa_certs)} TSA certificates")
                # Determine which certificates should be trust anchors vs other certs
                for i, cert_info in enumerate(tsa_certs):
                    cert_asn1 = cert_info['cert_asn1']
                    cert_type = cert_info['type']
                    provider = cert_info['provider']
                    cert_path = cert_info['path']
                    
                    logger.info(f"TSA cert {i}: type={cert_type}, provider={provider}, path={os.path.basename(cert_path)}")
                    logger.info(f"TSA cert {i} Subject: {cert_asn1.subject.human_friendly}")
                    logger.info(f"TSA cert {i} Issuer: {cert_asn1.issuer.human_friendly}")
                    
                    # Re-evaluate certificate purpose using enhanced detection
                    cert_purpose = self._determine_cert_purpose(cert_asn1, cert_path)
                    logger.info(f"TSA cert {i} determined purpose: {cert_purpose} (original type: {cert_type})")
                    
                    if cert_purpose == 'trust_root':
                        # CA certificates go to trust roots
                        trust_roots.append(cert_asn1)
                        logger.info(f"Added {provider} certificate to trust_roots: {cert_asn1.subject.human_friendly}")
                    else:
                        # TSA certificates go to other certs
                        other_certs.append(cert_asn1)
                        logger.info(f"Added {provider} certificate to other_certs: {cert_asn1.subject.human_friendly}")
            else:
                logger.warning(f"No TSA certificates found for {effective_tsa_url}")
            
            # Log final validation context configuration for debugging
            logger.info("=== VALIDATION CONTEXT DEBUG INFO ===")
            logger.info(f"trust_roots count: {len(trust_roots)}")
            for i, tr in enumerate(trust_roots):
                logger.info(f"  trust_root[{i}]: {tr.subject.human_friendly}")
                logger.debug(f"  trust_root[{i}] issuer: {tr.issuer.human_friendly}")
            
            logger.info(f"other_certs count: {len(other_certs)}")
            for i, oc in enumerate(other_certs):
                logger.info(f"  other_cert[{i}]: {oc.subject.human_friendly}")
                logger.debug(f"  other_cert[{i}] issuer: {oc.issuer.human_friendly}")
            
            logger.info(f"allow_fetching: {self.settings.ALLOW_FETCHING}")
            logger.info("=== END VALIDATION CONTEXT DEBUG ===")
            
            # Create proper validation context
            validation_context = ValidationContext(
                trust_roots=trust_roots,
                allow_fetching=self.settings.ALLOW_FETCHING,
                other_certs=other_certs,
                crls=[],  # Empty for now
                ocsps=[],  # Empty for now
            )
            
            logger.info(f"Successfully created validation context for {effective_tsa_url}")
            return validation_context
            
        except Exception as e:
            logger.error(f"Failed to create validation context for {tsa_url or self.settings.TSA_URL}: {e}")
            import traceback
            logger.debug(f"Validation context creation traceback: {traceback.format_exc()}")
            return None
    
    def _load_tsa_certificates_for_url(self, tsa_url: str) -> list:
        """Load TSA certificates dynamically based on the specific TSA URL being used"""
        tsa_certs = []
        
        try:
            from urllib.parse import urlparse
            
            # Parse TSA URL to get hostname
            parsed_url = urlparse(tsa_url)
            tsa_hostname = parsed_url.hostname
            
            if not tsa_hostname:
                logger.warning(f"Could not parse hostname from TSA URL: {tsa_url}")
                return []
            
            # Get trust directory from settings
            trust_dir = self.settings.TRUST_ANCHORS_DIR or "/trust"
            logger.info(f"Loading TSA certificates for {tsa_hostname} from {trust_dir}")
            
            # Look for TSA certificates by pattern
            import glob
            
            # Search for TSA certificates specific to this TSA provider
            tsa_patterns = [
                f"{trust_dir}/tsa_{tsa_hostname}_*.pem",  # Provider-specific certificates
                f"{trust_dir}/tsa_*.pem",                  # General TSA certificates
            ]
            
            # Add provider-specific patterns
            if "freetsa.org" in tsa_hostname:
                tsa_patterns.extend([
                    f"{trust_dir}/freetsa*.pem",
                    f"{trust_dir}/freetsa*.cer",
                ])
            elif "rfc3161.ai.moda" in tsa_hostname:
                tsa_patterns.extend([
                    f"{trust_dir}/rfc3161*.pem",
                    f"{trust_dir}/moda*.pem",
                ])
            
            certificate_files = []
            for pattern in tsa_patterns:
                certificate_files.extend(glob.glob(pattern))
            
            # Remove duplicates and load certificates
            loaded_count = 0
            for cert_path in set(certificate_files):
                try:
                    with open(cert_path, 'rb') as f:
                        cert_data = f.read()
                    
                    # Try PEM format first
                    try:
                        cert = x509.load_pem_x509_certificate(cert_data)
                        cert_der = cert.public_bytes(serialization.Encoding.DER)
                        cert_asn1 = asn1x509.Certificate.load(cert_der)
                    except:
                        # Try DER format
                        cert_asn1 = asn1x509.Certificate.load(cert_data)
                    
                    # Determine certificate type based on filename and certificate properties
                    cert_type = self._determine_cert_purpose(cert_asn1, cert_path)
                    provider = self._determine_tsa_provider(cert_path, tsa_hostname)
                    
                    tsa_certs.append({
                        'cert_asn1': cert_asn1,
                        'type': cert_type,  # Keep for backward compatibility
                        'purpose': cert_type,  # New purpose field
                        'provider': provider,
                        'path': cert_path
                    })
                    
                    loaded_count += 1
                    logger.info(f"Loaded TSA certificate: {os.path.basename(cert_path)} (type: {cert_type}, provider: {provider})")
                    
                    # Log certificate details for debugging
                    subject = cert_asn1.subject.human_friendly
                    issuer = cert_asn1.issuer.human_friendly
                    logger.debug(f"Certificate Subject: {subject}")
                    logger.debug(f"Certificate Issuer: {issuer}")
                    
                except Exception as e:
                    logger.warning(f"Failed to load certificate {cert_path}: {e}")
            
            logger.info(f"Successfully loaded {loaded_count} TSA certificates for {tsa_hostname}")
                    
        except Exception as e:
            logger.error(f"Error loading TSA certificates for {tsa_url}: {e}")
        
        return tsa_certs
    
    def _determine_cert_purpose(self, cert_asn1, cert_source: str) -> str:
        """Determine if certificate should be trust_root or other_cert"""
        
        # Check Basic Constraints extension
        if self._is_ca_certificate(cert_asn1):
            # Further check if it's a root CA (self-signed)
            if self._is_self_signed(cert_asn1):
                return 'trust_root'
            else:
                # Intermediate CA goes to other_certs
                return 'other_cert'
        
        # Check Extended Key Usage for timestamping
        if self._has_timestamping_eku(cert_asn1):
            return 'other_cert'
        
        # Check source URL patterns
        source_lower = cert_source.lower()
        if any(pattern in source_lower for pattern in ['cacert', 'root', 'ca.pem']):
            return 'trust_root'
        elif any(pattern in source_lower for pattern in ['tsa', 'timestamp']):
            return 'other_cert'
        
        return 'other_cert'  # Conservative default
    
    def _is_ca_certificate(self, cert_asn1) -> bool:
        """Check if certificate has CA basic constraints"""
        try:
            extensions = cert_asn1['tbs_certificate']['extensions']
            if extensions:
                for ext in extensions:
                    if ext['extn_id'].dotted == '2.5.29.19':  # Basic Constraints OID
                        basic_constraints = ext['extn_value'].parsed
                        return basic_constraints.get('ca', False)
        except Exception:
            pass
        return False
    
    def _is_self_signed(self, cert_asn1) -> bool:
        """Check if certificate is self-signed (issuer == subject)"""
        try:
            return cert_asn1.subject == cert_asn1.issuer
        except Exception:
            return False
    
    def _has_timestamping_eku(self, cert_asn1) -> bool:
        """Check if certificate has timestamping extended key usage"""
        try:
            extensions = cert_asn1['tbs_certificate']['extensions']
            if extensions:
                for ext in extensions:
                    if ext['extn_id'].dotted == '2.5.29.37':  # Extended Key Usage OID
                        eku = ext['extn_value'].parsed
                        # Timestamping OID: 1.3.6.1.5.5.7.3.8
                        return '1.3.6.1.5.5.7.3.8' in [str(usage) for usage in eku]
        except Exception:
            pass
        return False
    
    def _determine_tsa_provider(self, cert_source: str, tsa_hostname: str) -> str:
        """Determine TSA provider from certificate source and hostname"""
        source_lower = cert_source.lower()
        
        if "freetsa" in source_lower or "freetsa.org" in tsa_hostname:
            return "FreeTSA"
        elif "rfc3161" in source_lower or "moda" in source_lower or "rfc3161.ai.moda" in tsa_hostname:
            return "RFC3161.ai.moda"
        elif "globalsign" in source_lower:
            return "GlobalSign"
        elif "digicert" in source_lower:
            return "DigiCert"
        else:
            return f"TSA-{tsa_hostname}"
    
    def _determine_effective_profile(self, requested_profile: PAdESProfile, 
                                   tsa_available: bool, ltv_available: bool) -> Tuple[PAdESProfile, list]:
        """
        Determine effective PAdES profile based on available services
        
        Returns:
            - Effective profile (may be downgraded)
            - List of warnings explaining any downgrades
        """
        warnings = []
        effective_profile = requested_profile
        
        # Check LTV availability
        if requested_profile in [PAdESProfile.B_LT, PAdESProfile.B_LTA]:
            if not ltv_available:
                effective_profile = PAdESProfile.B_B
                warnings.append("LTV data unavailable; downgraded to B-B profile")
        
        # Check TSA availability
        if requested_profile in [PAdESProfile.B_T, PAdESProfile.B_LTA]:
            if not tsa_available:
                if effective_profile == PAdESProfile.B_LTA:
                    effective_profile = PAdESProfile.B_LT
                    warnings.append("TSA unavailable; downgraded to B-LT profile")
                elif effective_profile == PAdESProfile.B_T:
                    effective_profile = PAdESProfile.B_B
                    warnings.append("TSA unavailable; downgraded to B-B profile")
        
        if effective_profile != requested_profile:
            logger.info(f"Profile downgraded: {requested_profile} → {effective_profile}")
        
        return effective_profile, warnings
    
    @contextmanager
    def _secure_memory_context(self):
        """Context manager for secure memory handling"""
        try:
            yield
        finally:
            # Clear sensitive data from memory
            if self._private_key:
                # Note: In a real implementation, you'd want to use secure memory
                # and proper cleanup mechanisms
                logger.debug("Clearing private key from memory")
                self._private_key = None
    
    def _execute_pdf_signing(self, pdf_signer, pdf_writer, output_path: str) -> None:
        """Execute PDF signing in a synchronous context (for use in thread executor)"""
        with open(output_path, 'wb') as output_stream:
            pdf_signer.sign_pdf(pdf_writer, output=output_stream)
    
    def _calculate_signature_position(self, visible_sig: VisibleSignature, page_width: float, page_height: float) -> Tuple[float, float, float, float]:
        """
        Calculate signature rectangle based on position and margin
        
        Returns:
            Tuple of (x1, y1, x2, y2) coordinates in points
        """
        # Get signature dimensions from request, environment, or defaults
        sig_width = (
            visible_sig.width or 
            self.settings.DEFAULT_SIGNATURE_WIDTH or 
            200.0
        )
        sig_height = (
            visible_sig.height or 
            self.settings.DEFAULT_SIGNATURE_HEIGHT or 
            80.0
        )
        
        margin = visible_sig.margin
        
        if visible_sig.position == "top-left":
            x1 = margin
            y1 = page_height - margin - sig_height
            x2 = x1 + sig_width
            y2 = y1 + sig_height
            
        elif visible_sig.position == "top-right":
            x1 = page_width - margin - sig_width
            y1 = page_height - margin - sig_height
            x2 = x1 + sig_width
            y2 = y1 + sig_height
            
        elif visible_sig.position == "bottom-left":
            x1 = margin
            y1 = margin
            x2 = x1 + sig_width
            y2 = y1 + sig_height
            
        elif visible_sig.position == "bottom-right":
            x1 = page_width - margin - sig_width
            y1 = margin
            x2 = x1 + sig_width
            y2 = y1 + sig_height
            
        else:
            # Fallback to bottom-right
            x1 = page_width - margin - sig_width
            y1 = margin
            x2 = x1 + sig_width
            y2 = y1 + sig_height
        
        return (x1, y1, x2, y2)
    
    # Custom text template method removed - using pyHanko default appearance for now
    # Future enhancement: implement custom text when pyHanko layout issues are resolved
    
    def _create_default_stamp_text(self, visible_sig: VisibleSignature, 
                                  signer_name: str, timestamp: str, organization: str) -> str:
        """Create default stamp text with certificate holder, timestamp, and organization (legacy method)"""
        
        if visible_sig.custom_text:
            # Use custom text with placeholders
            return visible_sig.custom_text.replace(
                '%(signer)s', signer_name
            ).replace(
                '%(timestamp)s', timestamp
            ).replace(
                '%(organization)s', organization
            )
        
        # Default stamp text
        stamp_lines = [
            f"Signed by: {signer_name}",
            f"Signed at: {timestamp}",
            f"Signed for: {organization}" if organization else "Digitally signed document"
        ]
        
        return "\n".join(stamp_lines)
    
    # Legacy appearance creation method removed - now using pyHanko's built-in capabilities
    
    async def sign_pdf(self, pdf_data: bytes, profile: PAdESProfile, digest_algo: DigestAlgorithm,
                 cert_pem: Optional[str] = None, key_pem: Optional[str] = None,
                 key_passphrase: Optional[str] = None, visible_sig: Optional[VisibleSignature] = None,
                 tsa_url: Optional[str] = None,
                 reason: Optional[str] = None, location: Optional[str] = None,
                 contact_info: Optional[str] = None, field_name: str = "Signature1",
                 transfer_note_organization: Optional[str] = None,
                 transfer_note_statement: Optional[str] = None,
                 transfer_note_server: Optional[str] = None) -> Dict[str, Any]:
        """
        Sign PDF with specified parameters
        
        Returns:
            Dictionary with signed PDF data and metadata
        """
        
        with self._secure_memory_context():
            try:
                # Create signer
                self._signer = self._create_signer(cert_pem, key_pem, key_passphrase)
                
                # Ensure TSA trust is initialized before creating TSA timestamper and validation context
                await self._ensure_tsa_trust_initialized(tsa_url)
                
                # Check TSA availability
                tsa_timestamper = self._create_tsa_timestamper(tsa_url)
                tsa_available = tsa_timestamper is not None
                
                # Check LTV availability with dynamic TSA trust based on requested TSA URL
                validation_context = self._create_validation_context(tsa_url)
                ltv_available = validation_context is not None
                
                # Determine effective profile
                effective_profile, warnings = self._determine_effective_profile(
                    profile, tsa_available, ltv_available
                )
                
                # Clean PDF for signing to avoid hybrid cross-reference issues
                cleaned_pdf_data = self._clean_pdf_for_signing(pdf_data)
                
                # Resolve transfer note fields from request or config defaults
                resolved_org = transfer_note_organization or self.settings.TRANSFER_NOTE_ORGANIZATION
                resolved_statement = transfer_note_statement or self.settings.TRANSFER_NOTE_STATEMENT
                resolved_server = transfer_note_server or self.settings.TRANSFER_NOTE_SERVER
                
                # Perform actual PDF signing with the cleaned PDF data
                signed_pdf_data, actual_profile, signing_warnings = await self._perform_pdf_signing(
                    cleaned_pdf_data, effective_profile, digest_algo, visible_sig, tsa_timestamper,
                    validation_context, reason, location, contact_info, field_name,
                    resolved_org, resolved_statement, resolved_server
                )
                
                # Merge any warnings from signing
                all_warnings = warnings + signing_warnings
                
                # Prepare result
                result = {
                    'signed_pdf': signed_pdf_data,
                    'profile_requested': profile.value,
                    'profile_effective': actual_profile.value,
                    'warnings': all_warnings if all_warnings else [],
                    'tsa_available': tsa_available,
                    'ltv_available': ltv_available,
                    'signer_subject': extract_certificate_subject(
                        self._certificate.public_bytes(
                            serialization.Encoding.PEM
                        ).decode()
                    ) if self._certificate else 'Unknown'
                }
                
                logger.info(f"PDF signing completed: {profile.value} → {actual_profile.value}")
                return result
                
            except Exception as e:
                logger.error(f"PDF signing failed: {e}")
                raise SigningError(f"PDF signing failed: {e}")
    
    def get_signer_info(self) -> Dict[str, Any]:
        """Get information about the current signer"""
        if not self._certificate:
            return {'status': 'no_signer_configured'}
        
        try:
            subject = extract_certificate_subject(
                self._certificate.public_bytes(
                    serialization.Encoding.PEM
                ).decode()
            )
            
            return {
                'status': 'configured',
                'subject': subject,
                'key_type': type(self._private_key).__name__ if self._private_key else None,
                'cert_chain_length': len(self._cert_chain) if self._cert_chain else 0
            }
            
        except Exception as e:
            logger.error(f"Failed to get signer info: {e}")
            return {'status': 'error', 'error': str(e)}


# Global signer service instance
signer_service = SignerService()
