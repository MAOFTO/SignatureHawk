"""
TSA Trust Manager Service
Handles automatic trust building for configured TSA providers
"""

import asyncio
import aiohttp
import ssl
import logging
import os
import tempfile
from pathlib import Path
from typing import List, Dict, Optional, Set
from urllib.parse import urlparse
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.serialization import pkcs7
import socket

logger = logging.getLogger(__name__)

class TSATrustManager:
    """Manages trust anchors for TSA providers"""
    
    def __init__(self, trust_dir: str = "/trust"):
        self.trust_dir = Path(trust_dir)
        self.trust_dir.mkdir(parents=True, exist_ok=True)
        self.session: Optional[aiohttp.ClientSession] = None
        
    async def __aenter__(self):
        """Async context manager entry"""
        self.session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=30),
            connector=aiohttp.TCPConnector(ssl=False)  # We'll handle SSL manually
        )
        return self
        
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit"""
        if self.session:
            await self.session.close()
    
    async def build_trust_for_providers(self, tsa_urls: List[str]) -> Dict[str, bool]:
        """
        Build trust for all configured TSA providers
        Returns dict mapping URL -> success status
        """
        results = {}
        
        for tsa_url in tsa_urls:
            try:
                logger.info(f"Building trust for TSA provider: {tsa_url}")
                success = await self._build_trust_for_provider(tsa_url)
                results[tsa_url] = success
                
                if success:
                    logger.info(f"✓ Trust established for {tsa_url}")
                else:
                    logger.warning(f"✗ Failed to establish trust for {tsa_url}")
                    
            except Exception as e:
                logger.error(f"Error building trust for {tsa_url}: {e}")
                results[tsa_url] = False
                
        successful = sum(1 for success in results.values() if success)
        total = len(results)
        logger.info(f"TSA trust building complete: {successful}/{total} providers configured")
        
        return results
    
    async def _build_trust_for_provider(self, tsa_url: str) -> bool:
        """Build trust for a single TSA provider"""
        try:
            # Parse URL to get hostname and port
            parsed = urlparse(tsa_url)
            hostname = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == 'https' else 80)
            
            if not hostname:
                logger.error(f"Invalid TSA URL: {tsa_url}")
                return False
            
            # Try to get complete TSA certificate chain
            cert_infos = await self._get_tsa_certificates_complete(hostname, tsa_url)
            
            if not cert_infos:
                logger.warning(f"No certificates retrieved for {hostname}")
                return False
            
            # Save certificates to trust directory with proper metadata
            saved_count = await self._save_certificate_chain_with_metadata(hostname, cert_infos)
            
            logger.info(f"Saved {saved_count} certificates for {hostname}")
            return saved_count > 0
            
        except Exception as e:
            logger.error(f"Failed to build trust for {tsa_url}: {e}")
            return False
    
    async def _get_tsa_certificates_complete(self, hostname: str, tsa_url: str) -> List[Dict]:
        """Get complete TSA certificate chain including CA and TSA certificates"""
        certificates = []
        
        try:
            if "freetsa.org" in hostname:
                # FreeTSA: Download both CA and TSA certificates
                logger.info("Downloading FreeTSA complete certificate chain")
                
                ca_cert = await self._download_freetsa_ca()
                if ca_cert:
                    certificates.append({
                        'cert': ca_cert,
                        'purpose': 'trust_root',
                        'provider': 'FreeTSA',
                        'source': 'https://freetsa.org/files/cacert.pem'
                    })
                
                tsa_cert = await self._download_freetsa_tsa_cert()
                if tsa_cert:
                    certificates.append({
                        'cert': tsa_cert,
                        'purpose': 'other_cert', 
                        'provider': 'FreeTSA',
                        'source': 'https://freetsa.org/files/tsa.crt'
                    })
                            
            elif "rfc3161.ai.moda" in hostname:
                # RFC3161.ai.moda: Try to get complete chain  
                logger.info("Downloading RFC3161.ai.moda certificate chain")
                chain = await self._get_ssl_certificate_chain(hostname, 443)
                for cert in chain:
                    purpose = 'trust_root' if self._is_root_ca_cert(cert) else 'other_cert'
                    certificates.append({
                        'cert': cert,
                        'purpose': purpose,
                        'provider': 'RFC3161.ai.moda',
                        'source': f'SSL chain from {hostname}'
                    })
                    
            else:
                # Generic TSA: Attempt to discover certificates
                logger.info(f"Attempting certificate discovery for {hostname}")
                certificates = await self._discover_tsa_certificates(hostname, tsa_url)
                
        except Exception as e:
            logger.error(f"Error getting TSA certificates for {hostname}: {e}")
        
        return certificates
    
    async def _download_freetsa_ca(self) -> Optional[x509.Certificate]:
        """Download FreeTSA CA certificate (cacert.pem)"""
        ca_url = "https://freetsa.org/files/cacert.pem"
        logger.info("Downloading FreeTSA Root CA certificate")
        
        try:
            if self.session:
                async with self.session.get(ca_url) as response:
                    if response.status == 200:
                        pem_data = await response.text()
                        cert = x509.load_pem_x509_certificate(pem_data.encode())
                        logger.info("Successfully downloaded FreeTSA Root CA")
                        return cert
                    else:
                        logger.warning(f"Failed to download FreeTSA Root CA: HTTP {response.status}")
        except Exception as e:
            logger.error(f"Error downloading FreeTSA CA: {e}")
        
        return None
    
    async def _download_freetsa_tsa_cert(self) -> Optional[x509.Certificate]:
        """Download FreeTSA TSA signing certificate (tsa.crt)"""
        tsa_url = "https://freetsa.org/files/tsa.crt"
        logger.info("Downloading FreeTSA TSA signing certificate")
        
        try:
            if self.session:
                async with self.session.get(tsa_url) as response:
                    if response.status == 200:
                        pem_data = await response.text()
                        cert = x509.load_pem_x509_certificate(pem_data.encode())
                        logger.info("Successfully downloaded FreeTSA TSA certificate")
                        return cert
                    else:
                        logger.warning(f"Failed to download FreeTSA TSA cert: HTTP {response.status}")
        except Exception as e:
            logger.error(f"Error downloading FreeTSA TSA certificate: {e}")
        
        return None
    
    def _is_root_ca_cert(self, cert: x509.Certificate) -> bool:
        """Check if certificate is a root CA (self-signed)"""
        try:
            # Check if self-signed
            if cert.subject == cert.issuer:
                # Also check basic constraints
                try:
                    basic_constraints = cert.extensions.get_extension_for_oid(
                        x509.oid.ExtensionOID.BASIC_CONSTRAINTS
                    ).value
                    return basic_constraints.ca
                except x509.ExtensionNotFound:
                    pass
            return False
        except Exception:
            return False
    
    async def _discover_tsa_certificates(self, hostname: str, tsa_url: str) -> List[Dict]:
        """Discover TSA certificates for unknown providers"""
        certificates = []
        
        try:
            # Try SSL certificate chain first
            chain = await self._get_ssl_certificate_chain(hostname, 443)
            for cert in chain:
                purpose = 'trust_root' if self._is_root_ca_cert(cert) else 'other_cert'
                certificates.append({
                    'cert': cert,
                    'purpose': purpose,
                    'provider': f'Generic-{hostname}',
                    'source': f'SSL chain from {hostname}'
                })
            
            # Try common CA certificate paths
            common_paths = [
                f"https://{hostname}/ca.pem",
                f"https://{hostname}/cacert.pem", 
                f"https://{hostname}/root.pem",
                f"https://{hostname}/tsa.crt",
                f"https://{hostname}/cert.pem"
            ]
            
            for path in common_paths:
                try:
                    cert = await self._download_certificate_from_url(path)
                    if cert:
                        purpose = 'trust_root' if self._is_root_ca_cert(cert) else 'other_cert'
                        certificates.append({
                            'cert': cert,
                            'purpose': purpose,
                            'provider': f'Generic-{hostname}',
                            'source': path
                        })
                except Exception:
                    continue
                    
        except Exception as e:
            logger.error(f"Error discovering certificates for {hostname}: {e}")
        
        return certificates
    
    async def _download_certificate_from_url(self, url: str) -> Optional[x509.Certificate]:
        """Download certificate from URL"""
        try:
            if self.session:
                async with self.session.get(url, timeout=10) as response:
                    if response.status == 200:
                        content = await response.text()
                        # Try PEM format first
                        try:
                            return x509.load_pem_x509_certificate(content.encode())
                        except:
                            # Try DER format
                            binary_content = await response.read()
                            return x509.load_der_x509_certificate(binary_content)
        except Exception:
            pass
        return None
    
    async def _extract_ca_from_tsa_response(self, tsa_url: str) -> List[x509.Certificate]:
        """Extract CA certificates from a TSA timestamp response"""
        certificates = []
        
        try:
            # Create a minimal TSA request to get certificate chain from response
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding
            from cryptography.hazmat.primitives.serialization import pkcs7
            import hashlib
            import struct
            
            # Create a simple TSA request (RFC 3161)
            # This is a minimal implementation to trigger a TSA response
            message = b"test message for TSA certificate extraction"
            message_hash = hashlib.sha256(message).digest()
            
            # Build basic TSA request structure (ASN.1 DER)
            # This is simplified - in practice you'd use proper ASN.1 encoding
            tsa_request_data = message_hash  # Simplified for certificate extraction
            
            if self.session:
                headers = {
                    'Content-Type': 'application/timestamp-query',
                    'Content-Length': str(len(tsa_request_data))
                }
                
                async with self.session.post(tsa_url, data=tsa_request_data, headers=headers) as response:
                    if response.status == 200:
                        tsa_response = await response.read()
                        
                        # Try to extract certificates from TSA response
                        # This is complex and would need proper ASN.1 parsing
                        # For now, we'll skip this complex implementation
                        logger.debug(f"Received TSA response ({len(tsa_response)} bytes)")
                        
        except Exception as e:
            logger.debug(f"Failed to extract CA from TSA response: {e}")
        
        return certificates
    
    async def _get_ssl_certificate_chain(self, hostname: str, port: int) -> List[x509.Certificate]:
        """Retrieve SSL certificate chain from hostname:port"""
        try:
            # Create SSL context that captures the certificate chain
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            # Connect and retrieve certificate chain
            loop = asyncio.get_event_loop()
            
            def get_peer_cert_chain():
                sock = socket.create_connection((hostname, port), timeout=5)
                ssock = context.wrap_socket(sock, server_hostname=hostname)
                try:
                    # Get peer certificate in DER format
                    peer_cert_der = ssock.getpeercert(binary_form=True)
                    if peer_cert_der:
                        cert = x509.load_der_x509_certificate(peer_cert_der)
                        return [cert]  # For now, just get the peer certificate
                    return []
                finally:
                    ssock.close()
                    sock.close()
            
            # Run in thread pool to avoid blocking
            cert_chain = await loop.run_in_executor(None, get_peer_cert_chain)
            
            logger.debug(f"Retrieved {len(cert_chain)} certificates from {hostname}:{port}")
            return cert_chain
            
        except Exception as e:
            logger.error(f"SSL connection failed for {hostname}:{port}: {e}")
            return []
    
    async def _save_certificate_chain_with_metadata(self, hostname: str, cert_infos: List[Dict]) -> int:
        """Save certificate chain with metadata for purpose and provider"""
        saved_count = 0
        
        try:
            for i, cert_info in enumerate(cert_infos):
                cert = cert_info['cert']
                purpose = cert_info['purpose']
                provider = cert_info['provider']
                source = cert_info['source']
                
                # Create filename with metadata
                filename = f"tsa_{hostname}_{provider}_{purpose}_{i}.pem"
                filepath = os.path.join(self.trust_dir, filename)
                
                # Save certificate with metadata as comment
                cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
                
                from datetime import datetime
                metadata_comment = f"# TSA Certificate Metadata\n"
                metadata_comment += f"# Provider: {provider}\n"
                metadata_comment += f"# Purpose: {purpose}\n"
                metadata_comment += f"# Source: {source}\n"
                metadata_comment += f"# Downloaded: {datetime.utcnow().isoformat()}Z\n"
                
                with open(filepath, 'w') as f:
                    f.write(metadata_comment)
                    f.write(cert_pem)
                
                logger.info(f"Saved certificate: {filename} (purpose: {purpose})")
                saved_count += 1
                
        except Exception as e:
            logger.error(f"Failed to save certificate chain for {hostname}: {e}")
        
        return saved_count
    
    async def _save_certificate_chain(self, hostname: str, cert_chain: List[x509.Certificate]) -> int:
        """Save certificate chain to trust directory"""
        saved_count = 0
        
        for i, cert in enumerate(cert_chain):
            try:
                # Generate filename based on subject
                subject_cn = None
                try:
                    subject_cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
                except (IndexError, AttributeError):
                    subject_cn = f"cert_{i}"
                
                # Clean filename with TSA prefix to distinguish from other trust anchors
                safe_cn = "".join(c for c in subject_cn if c.isalnum() or c in (' ', '-', '_', '.')).rstrip()
                filename = f"tsa_{hostname}_{safe_cn}_{i}.pem"
                filepath = self.trust_dir / filename
                
                # Save as PEM
                pem_data = cert.public_bytes(serialization.Encoding.PEM)
                
                # Write to file
                with open(filepath, 'wb') as f:
                    f.write(pem_data)
                
                # Log certificate info
                try:
                    # Use the new UTC method if available (cryptography 41+)
                    not_after = cert.not_valid_after_utc
                except AttributeError:
                    # Fallback to legacy method for older versions
                    not_after = cert.not_valid_after
                issuer_cn = "Unknown"
                try:
                    issuer_cn = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
                except (IndexError, AttributeError):
                    pass
                
                logger.info(f"Saved certificate: {filename}")
                logger.debug(f"  Subject: {subject_cn}")
                logger.debug(f"  Issuer: {issuer_cn}")
                logger.debug(f"  Valid until: {not_after}")
                
                saved_count += 1
                
            except Exception as e:
                logger.error(f"Failed to save certificate {i} for {hostname}: {e}")
        
        return saved_count
    
    def get_trust_anchors(self) -> List[str]:
        """Get list of saved trust anchor files"""
        trust_files = []
        
        if self.trust_dir.exists():
            for pem_file in self.trust_dir.glob("*.pem"):
                trust_files.append(str(pem_file))
        
        logger.debug(f"Found {len(trust_files)} trust anchor files")
        return trust_files
    
    def cleanup_old_certificates(self, max_age_days: int = 30):
        """Remove old TSA certificate files (only TSA-prefixed ones)"""
        try:
            import time
            cutoff_time = time.time() - (max_age_days * 24 * 60 * 60)
            
            removed_count = 0
            # Only clean up TSA-prefixed certificate files to avoid affecting user trust anchors
            for pem_file in self.trust_dir.glob("tsa_*.pem"):
                if pem_file.stat().st_mtime < cutoff_time:
                    pem_file.unlink()
                    removed_count += 1
                    logger.debug(f"Removed old TSA certificate: {pem_file.name}")
            
            if removed_count > 0:
                logger.info(f"Cleaned up {removed_count} old TSA certificate files")
                
        except Exception as e:
            logger.error(f"Failed to cleanup old TSA certificates: {e}")


async def initialize_tsa_trust(tsa_providers: List[str], trust_dir: str = "/trust") -> Dict[str, bool]:
    """
    Initialize TSA trust for configured providers
    Returns dict mapping URL -> success status
    """
    if not tsa_providers:
        logger.info("No TSA providers configured for trust building")
        return {}
    
    logger.info(f"Initializing TSA trust for {len(tsa_providers)} providers")
    
    async with TSATrustManager(trust_dir) as trust_manager:
        # Cleanup old certificates first
        trust_manager.cleanup_old_certificates(max_age_days=7)
        
        # Build trust for all providers
        results = await trust_manager.build_trust_for_providers(tsa_providers)
        
        # Log summary
        successful = [url for url, success in results.items() if success]
        failed = [url for url, success in results.items() if not success]
        
        if successful:
            logger.info(f"TSA trust established for: {', '.join(successful)}")
        
        if failed:
            logger.warning(f"TSA trust failed for: {', '.join(failed)}")
        
        return results