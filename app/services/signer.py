"""
Core PDF signing service for SignatureHawk
Implements PDF signing using pyHanko with PAdES compliance
"""

# Enable hybrid cross-references for complex PDFs BEFORE importing pyHanko
import os
os.environ['PYHANKO_HYBRID_XREFS'] = '1'

import logging
import tempfile
from typing import Optional, Tuple, Dict, Any, Union
from pathlib import Path
from contextlib import contextmanager

from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from asn1crypto import pem
from asn1crypto import x509 as asn1x509

from pyhanko.sign import SimpleSigner, PdfSigner, PdfSignatureMetadata, sign_pdf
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
            root_path = ".keys/root.pem"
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
            
            # Validate key strength
            if isinstance(key, rsa.RSAPrivateKey):
                key_size = key.key_size
                if key_size < 2048:
                    logger.warning(f"RSA key size {key_size} is below recommended minimum of 2048 bits")
                    if key_size < 1024:
                        raise KeyError(f"RSA key size {key_size} is too small (minimum 1024 bits)")
            
            elif isinstance(key, ec.EllipticCurvePrivateKey):
                curve_name = key.curve.name
                if curve_name not in ['secp256r1', 'secp384r1', 'secp521r1']:
                    logger.warning(f"Elliptic curve {curve_name} may not be optimal for PAdES")
            
            return True
            
        except Exception as e:
            logger.error(f"Certificate-key pair validation failed: {e}")
            return False
    
    def _create_signer(self, cert_pem: Optional[str] = None, key_pem: Optional[str] = None, 
                       key_passphrase: Optional[str] = None) -> SimpleSigner:
        """Create pyHanko signer from PEM data or file paths"""
        
        # Determine source of certificate and key
        if cert_pem and key_pem:
            # Use PEM strings from request
            logger.info("Using certificate and key from request")
            cert = x509.load_pem_x509_certificate(cert_pem.encode())
            key = load_pem_private_key(key_pem.encode(), password=key_passphrase.encode() if key_passphrase else None)
            chain = []
            
        else:
            # Use file paths from configuration
            logger.info("Using certificate and key from configuration files")
            
            if not self.settings.CERT_PEM_PATH or not self.settings.KEY_PEM_PATH:
                raise SignerServiceError("Certificate and key paths not configured")
            
            # Load your new certificate structure
            cert = self._load_certificate_from_file(".keys/myCert.pem")  # Your leaf certificate
            key = self._load_private_key_from_file(self.settings.KEY_PEM_PATH, key_passphrase)
            chain = self._load_certificate_chain(".keys/intermediate.pem")  # Intermediate certificate
        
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
            
            signer = SimpleSigner(
                signing_cert=asn1_cert,
                signing_key=asn1_key,
                cert_registry=chain if chain else None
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
    

    
    def _perform_pdf_signing(self, pdf_data: bytes, profile: PAdESProfile, digest_algo: DigestAlgorithm,
                             visible_sig: Optional[VisibleSignature] = None, 
                             tsa_timestamper: Optional[HTTPTimeStamper] = None,
                             validation_context: Optional[ValidationContext] = None,
                             reason: Optional[str] = None, location: Optional[str] = None,
                             contact_info: Optional[str] = None, field_name: str = "Signature1",
                             transfer_note_org: Optional[str] = None,
                             transfer_note_statement: Optional[str] = None,
                             transfer_note_server: Optional[str] = None) -> bytes:
        """
        Perform actual PDF signing using pyHanko
        
        Returns:
            Signed PDF data as bytes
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
                    
                    # Perform the signing using SimpleSigner with proper signature field specification
                    with open(output_file_path, 'wb') as output_stream:
                        sign_pdf(
                            pdf_writer,
                            output=output_stream,
                            signer=self._signer,
                            signature_meta=signature_meta,
                            timestamper=tsa_timestamper if profile in [PAdESProfile.B_T, PAdESProfile.B_LTA] else None,
                            # Pass the signature field specification for visible signatures
                            new_field_spec=sig_field_spec if visible_sig else None
                        )
                
                # Read the signed PDF
                with open(output_file_path, 'rb') as signed_file:
                    signed_pdf_data = signed_file.read()
                
                logger.info(f"PDF signing successful: input_size={len(pdf_data)}, output_size={len(signed_pdf_data)}")
                return signed_pdf_data
                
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
        """Create TSA timestamper if TSA is available"""
        url = tsa_url or self.settings.TSA_URL
        
        try:
            timestamper = HTTPTimeStamper(url)
            # Test TSA availability
            # TODO: Add actual TSA test
            logger.info(f"TSA timestamper created for: {url}")
            return timestamper
            
        except Exception as e:
            logger.warning(f"Failed to create TSA timestamper for {url}: {e}")
            return None
    
    def _create_validation_context(self) -> Optional[ValidationContext]:
        """Create validation context for LTV profiles if available"""
        try:
            # Create a proper validation context with your CA certificate chain
            
            # Load root CA as trust anchor
            root_cert = self._load_root_certificate()
            if not root_cert:
                logger.warning("Root CA not available, falling back to development mode")
                # Fallback: use leaf certificate as trust root (development mode)
                if self._certificate:
                    cert_der = self._certificate.public_bytes(serialization.Encoding.DER)
                    trust_roots = [asn1x509.Certificate.load(cert_der)]
                else:
                    return None
            else:
                # Use proper root CA as trust anchor
                root_der = root_cert.public_bytes(serialization.Encoding.DER)
                trust_roots = [asn1x509.Certificate.load(root_der)]
            
            # Add intermediate certificates if available
            other_certs = []
            if self._cert_chain:
                for chain_cert in self._cert_chain:
                    try:
                        chain_der = chain_cert.public_bytes(serialization.Encoding.DER)
                        chain_asn1 = asn1x509.Certificate.load(chain_der)
                        other_certs.append(chain_asn1)
                    except Exception as e:
                        logger.warning(f"Failed to convert chain certificate: {e}")
            
            # Add FreeTSA certificates for B-LTA support
            freetsa_certs = self._load_freetsa_certificates()
            if freetsa_certs:
                other_certs.extend(freetsa_certs)
                logger.info(f"Added {len(freetsa_certs)} FreeTSA certificates to validation context")
            
            # Create proper validation context
            validation_context = ValidationContext(
                trust_roots=trust_roots,  # Root CA as trust anchor
                allow_fetching=self.settings.ALLOW_FETCHING,
                other_certs=other_certs,  # Include intermediate certificates + FreeTSA
                crls=[],  # Empty for now
                ocsps=[],  # Empty for now
            )
            
            logger.info(f"Created validation context with {len(trust_roots)} trust root(s) and {len(other_certs)} other certificates")
            return validation_context
            
        except Exception as e:
            logger.warning(f"Failed to create validation context: {e}")
            return None
    
    def _load_freetsa_certificates(self) -> list:
        """Load FreeTSA certificates for TSA validation"""
        freetsa_certs = []
        
        try:
            # Load FreeTSA CA certificate
            freetsa_ca_path = ".keys/freetsa_ca.pem"
            if os.path.exists(freetsa_ca_path):
                with open(freetsa_ca_path, 'rb') as f:
                    ca_data = f.read()
                
                ca_cert = x509.load_pem_x509_certificate(ca_data)
                ca_der = ca_cert.public_bytes(serialization.Encoding.DER)
                ca_asn1 = asn1x509.Certificate.load(ca_der)
                freetsa_certs.append(ca_asn1)
                logger.info("Loaded FreeTSA CA certificate")
            
            # Load FreeTSA TSA certificate
            freetsa_tsa_path = ".keys/freetsa_tsa.pem"
            if os.path.exists(freetsa_tsa_path):
                with open(freetsa_tsa_path, 'rb') as f:
                    tsa_data = f.read()
                
                tsa_cert = x509.load_pem_x509_certificate(tsa_data)
                tsa_der = tsa_cert.public_bytes(serialization.Encoding.DER)
                tsa_asn1 = asn1x509.Certificate.load(tsa_der)
                freetsa_certs.append(tsa_asn1)
                logger.info("Loaded FreeTSA TSA certificate")
            
        except Exception as e:
            logger.warning(f"Failed to load FreeTSA certificates: {e}")
        
        return freetsa_certs
    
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
    
    def sign_pdf(self, pdf_data: bytes, profile: PAdESProfile, digest_algo: DigestAlgorithm,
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
                
                # Check TSA availability
                tsa_timestamper = self._create_tsa_timestamper(tsa_url)
                tsa_available = tsa_timestamper is not None
                
                # Check LTV availability
                validation_context = self._create_validation_context()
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
                signed_pdf_data = self._perform_pdf_signing(
                    cleaned_pdf_data, effective_profile, digest_algo, visible_sig, tsa_timestamper,
                    validation_context, reason, location, contact_info, field_name,
                    resolved_org, resolved_statement, resolved_server
                )
                
                # Prepare result
                result = {
                    'signed_pdf': signed_pdf_data,
                    'profile_requested': profile.value,
                    'profile_effective': effective_profile.value,
                    'warnings': warnings,
                    'tsa_available': tsa_available,
                    'ltv_available': ltv_available,
                    'signer_subject': extract_certificate_subject(
                        self._certificate.public_bytes(
                            serialization.Encoding.PEM
                        ).decode()
                    ) if self._certificate else 'Unknown'
                }
                
                logger.info(f"PDF signing completed: {profile.value} → {effective_profile.value}")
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
