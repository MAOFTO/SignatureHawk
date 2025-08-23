"""
Configuration management for SignatureHawk
Handles environment variables and application settings
"""

import os
from functools import lru_cache
from typing import List, Optional
from pydantic_settings import BaseSettings
from pydantic import validator, Field


class Settings(BaseSettings):
    """Application settings with environment variable support"""
    
    # Application metadata
    APP_NAME: str = Field(default="SignatureHawk", env="APP_NAME")
    APP_VERSION: str = Field(default="1.0.0", env="APP_VERSION")
    APP_PORT: int = Field(default=8080, env="APP_PORT")
    
    # PAdES configuration
    DEFAULT_PROFILE: str = Field(default="B-LTA", env="DEFAULT_PROFILE")
    DEFAULT_FIELD: str = Field(default="Signature1", env="DEFAULT_FIELD")
    DIGEST: str = Field(default="sha512", env="DIGEST")
    
    # Certificate and key paths
    CERT_PEM_PATH: Optional[str] = Field(default=None, env="CERT_PEM_PATH")
    KEY_PEM_PATH: Optional[str] = Field(default=None, env="KEY_PEM_PATH")
    KEY_PASSPHRASE_FILE: Optional[str] = Field(default=None, env="KEY_PASSPHRASE_FILE")
    CHAIN_PEM_PATH: Optional[str] = Field(default=None, env="CHAIN_PEM_PATH")
    TRUST_ANCHORS_DIR: Optional[str] = Field(default=None, env="TRUST_ANCHORS_DIR")
    
    # TSA and validation settings
    TSA_URL: str = Field(default="https://freetsa.org/tsr", env="TSA_URL")
    TSA_PROVIDERS: str = Field(default="https://freetsa.org/tsr", env="TSA_PROVIDERS")
    ALLOW_FETCHING: bool = Field(default=True, env="ALLOW_FETCHING")
    
    # Transfer Note default values
    TRANSFER_NOTE_ORGANIZATION: Optional[str] = Field(default=None, env="TRANSFER_NOTE_ORGANIZATION")
    TRANSFER_NOTE_STATEMENT: Optional[str] = Field(default=None, env="TRANSFER_NOTE_STATEMENT")
    TRANSFER_NOTE_SERVER: Optional[str] = Field(default=None, env="TRANSFER_NOTE_SERVER")
    
    # Response and upload settings
    RETURN_MODE: str = Field(default="pdf", env="RETURN_MODE")
    MAX_UPLOAD_MB: int = Field(default=25, env="MAX_UPLOAD_MB")
    
    # File size limits with enhanced validation
    MIN_FILE_SIZE_KB: int = Field(default=1, env="MIN_FILE_SIZE_KB")  # Minimum 1KB
    MAX_FILE_SIZE_MB: int = Field(default=25, env="MAX_FILE_SIZE_MB")  # Maximum 25MB
    MAX_FILE_SIZE: int = Field(default=25 * 1024 * 1024)  # 25MB in bytes (calculated)
    
    # Visible signature defaults
    DEFAULT_SIGNATURE_WIDTH: float = Field(default=200.0, env="DEFAULT_SIGNATURE_WIDTH")
    DEFAULT_SIGNATURE_HEIGHT: float = Field(default=80.0, env="DEFAULT_SIGNATURE_HEIGHT")
    DEFAULT_SIGNATURE_X: float = Field(default=100.0, env="DEFAULT_SIGNATURE_X")
    DEFAULT_SIGNATURE_Y: float = Field(default=100.0, env="DEFAULT_SIGNATURE_Y")
    
    # Logging and debugging
    LOG_LEVEL: str = Field(default="INFO", env="LOG_LEVEL")
    DEBUG: bool = Field(default=False, env="DEBUG")
    
    # CORS settings
    ALLOWED_ORIGINS: List[str] = Field(
        default=["*"], 
        env="ALLOWED_ORIGINS"
    )
    
    # Security settings
    # MAX_FILE_SIZE: int = Field(default=25 * 1024 * 1024)  # 25MB in bytes
    
    @validator('DEFAULT_PROFILE')
    def validate_profile(cls, v):
        valid_profiles = ['B-B', 'B-T', 'B-LT', 'B-LTA']
        if v not in valid_profiles:
            raise ValueError(f'DEFAULT_PROFILE must be one of {valid_profiles}')
        return v
    
    @validator('DIGEST')
    def validate_digest(cls, v):
        valid_digests = ['sha256', 'sha384', 'sha512']
        if v not in valid_digests:
            raise ValueError(f'DIGEST must be one of {valid_digests}')
        return v
    
    @validator('RETURN_MODE')
    def validate_return_mode(cls, v):
        valid_modes = ['pdf', 'base64']
        if v not in valid_modes:
            raise ValueError(f'RETURN_MODE must be one of {valid_modes}')
        return v
    
    @validator('LOG_LEVEL')
    def validate_log_level(cls, v):
        valid_levels = ['DEBUG', 'INFO', 'WARNING', 'WARN', 'ERROR', 'CRITICAL']
        if v.upper() not in valid_levels:
            raise ValueError(f'LOG_LEVEL must be one of {valid_levels}')
        return v.upper()
    
    @validator('APP_PORT')
    def validate_port(cls, v):
        if not 1 <= v <= 65535:
            raise ValueError('APP_PORT must be between 1 and 65535')
        return v
    
    @validator('MAX_UPLOAD_MB')
    def validate_max_upload(cls, v):
        if v <= 0:
            raise ValueError('MAX_UPLOAD_MB must be positive')
        return v
    
    @validator('MAX_FILE_SIZE_MB')
    def validate_max_file_size_mb(cls, v):
        if v <= 0:
            raise ValueError('MAX_FILE_SIZE_MB must be positive')
        if v > 100:  # Reasonable upper limit
            raise ValueError('MAX_FILE_SIZE_MB cannot exceed 100MB')
        return v
    
    @validator('MIN_FILE_SIZE_KB')
    def validate_min_file_size_kb(cls, v):
        if v <= 0:
            raise ValueError('MIN_FILE_SIZE_KB must be positive')
        if v > 1000:  # Reasonable upper limit
            raise ValueError('MIN_FILE_SIZE_KB cannot exceed 1000KB')
        return v
    
    @validator('MAX_FILE_SIZE', pre=True, always=True)
    def calculate_max_file_size(cls, v, values):
        """Calculate MAX_FILE_SIZE from MAX_FILE_SIZE_MB"""
        if 'MAX_FILE_SIZE_MB' in values:
            return values['MAX_FILE_SIZE_MB'] * 1024 * 1024
        return v
    
    @validator('ALLOWED_ORIGINS', pre=True)
    def parse_allowed_origins(cls, v):
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(',')]
        return v
    
    @validator('TSA_PROVIDERS')
    def validate_tsa_providers(cls, v):
        if isinstance(v, str):
            providers = [provider.strip() for provider in v.split(',') if provider.strip()]
            # Validate URLs
            for provider in providers:
                if not provider.startswith(('http://', 'https://')):
                    raise ValueError(f'TSA provider must be a valid HTTP/HTTPS URL: {provider}')
            return v  # Return the original string
        return v
    
    def get_tsa_providers_list(self) -> List[str]:
        """Get TSA providers as a list"""
        if isinstance(self.TSA_PROVIDERS, str):
            return [provider.strip() for provider in self.TSA_PROVIDERS.split(',') if provider.strip()]
        return [self.TSA_PROVIDERS] if self.TSA_PROVIDERS else []
    
    class Config:
        case_sensitive = True
        extra = "ignore"


@lru_cache()
def get_settings() -> Settings:
    """Get cached application settings"""
    return Settings()


# Export settings instance
settings = get_settings()
