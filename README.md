# SignatureHawk

A dockerized REST API for advanced PDF signing with PAdES compliance and TR-RESISCAN alignment.

## Features

- **PAdES Compliant Signatures** - Support for B-B, B-T, B-LT, and B-LTA profiles
- **Graceful Degradation** - Automatically downgrades signature levels when TSA/OCSP services are unavailable
- **TR-RESISCAN Support** - Embed transfer notes and maintain audit trails for document scanning workflows
- **Dual Input Modes** - Accept JSON with base64 PDFs or multipart form uploads
- **Flexible Output** - Return raw PDF or JSON with metadata and warnings
- **Enterprise Ready** - Docker containerized with comprehensive configuration options

## Quick Start

### Prerequisites
- Docker and Docker Compose
- Valid X.509 certificate and private key for signing

### Basic Setup

1. Clone and navigate to the project:
```bash
git clone <repository-url>
cd SignatureHawk
```

2. Place your certificates in the `keys/` directory:
```bash
mkdir keys
cp your-cert.pem keys/cert.pem
cp your-key.pem keys/key.pem
```

3. Start the service:
```bash
docker-compose up --build
```

4. Test the health endpoint:
```bash
curl http://localhost:8080/healthz
```

## API Usage

### Sign PDF (JSON Mode)

```bash
curl -X POST "http://localhost:8080/api/v1/sign?as=base64" \
  -H "Content-Type: application/json" \
  -d '{
    "pdf_b64": "'$(base64 -w0 document.pdf)'",
    "profile": "B-LTA",
    "reason": "Document approval",
    "location": "Office",
    "visible": {
      "page": 1,
      "rect": [100, 100, 300, 150],
      "text": "Signed by %(signer)s"
    }
  }' | jq -r '.pdf_b64' | base64 -d > signed.pdf
```

### Sign PDF (Multipart Mode)

```bash
curl -X POST "http://localhost:8080/api/v1/sign" \
  -F pdf=@document.pdf \
  -F profile=B-LTA \
  -F reason="Document approval" \
  -o signed.pdf
```

## Configuration

The service can be configured through environment variables:

| Variable | Description | Default |
|----------|-------------|---------|
| `APP_PORT` | HTTP server port | `8080` |
| `DEFAULT_PROFILE` | Default PAdES profile (B-B/B-T/B-LT/B-LTA) | `B-LTA` |
| `DIGEST` | Hash algorithm (sha256/sha384/sha512) | `sha512` |
| `TSA_URL` | Timestamp server URL | `https://freetsa.org/tsr` |
| `CERT_PEM_PATH` | Path to signing certificate | `/keys/cert.pem` |
| `KEY_PEM_PATH` | Path to private key | `/keys/key.pem` |
| `ALLOW_FETCHING` | Enable OCSP/CRL fetching | `true` |
| `MAX_UPLOAD_MB` | Maximum PDF size in MB | `25` |

## Development

### Local Development

1. Install Python dependencies:
```bash
pip install -r requirements.txt
```

2. Set required environment variables:
```bash
export CERT_PEM_PATH=./keys/cert.pem
export KEY_PEM_PATH=./keys/key.pem
```

3. Run the development server:
```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8080
```

### Running Tests

```bash
pytest
```

## API Documentation

Once running, visit:
- Swagger UI: http://localhost:8080/docs
- ReDoc: http://localhost:8080/redoc
- OpenAPI JSON: http://localhost:8080/openapi.json

## Security

- Private keys and certificates are processed in memory only
- Sensitive data is never logged
- Input validation prevents malicious content
- Modern cryptographic algorithms required (SHA-1 rejected)
- Minimum key strengths enforced (RSA ≥2048, ECDSA P-256+)

## Support

For questions, issues, or contributions, please refer to the project documentation:
- `PDR.md` - Product Requirements Document
- `TASKS.md` - Implementation roadmap
- `CLAUDE.md` - Development context for AI assistants