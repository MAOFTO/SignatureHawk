# SignatureHawk 🦅

[![Docker Image](https://img.shields.io/docker/image-size/martinlehnert/signaturehawk/latest?style=flat-square)](https://hub.docker.com/r/martinlehnert/signaturehawk)
[![Docker Pulls](https://img.shields.io/docker/pulls/martinlehnert/signaturehawk?style=flat-square)](https://hub.docker.com/r/martinlehnert/signaturehawk)
[![GitHub release (latest by date)](https://img.shields.io/github/v/release/MAOFTO/SignatureHawk?style=flat-square)](https://github.com/MAOFTO/SignatureHawk/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)

**Drop-in Docker REST API that seals PDFs with PAdES/LTV—TR-RESISCAN savvy, TSA-smart.**

## 🚀 Features

- **PAdES Compliance**: Full support for B-B, B-T, B-LT, and B-LTA profiles
- **TSA Integration**: Built-in FreeTSA support with automatic fallback
- **LTV Support**: Long-Term Validation for signature longevity
- **TR-RESISCAN Alignment**: Transfer note embedding for compliance
- **Visible Signatures**: Customizable positioning and styling
- **Multiple Algorithms**: SHA-256, SHA-384, SHA-512 support
- **Docker Ready**: Drop-in containerized solution
- **REST API**: Simple HTTP interface for integration

## 🏗️ Architecture

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   FastAPI App   │───▶│  Signer Service  │───▶│   pyHanko Core  │
└─────────────────┘    └──────────────────┘    └─────────────────┘
         │                       │                       │
         ▼                       ▼                       ▼
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Middleware    │    │  TSA Service     │    │  PDF Processing │
│ (Logging, Auth) │    │ (FreeTSA, etc.)  │    │ (pikepdf, etc.) │
└─────────────────┘    └──────────────────┘    └─────────────────┘
```

## 🐳 Quick Start

### Using Docker Hub (Recommended)

```bash
# Pull the latest image
docker pull martinlehnert/signaturehawk:latest

# Run the container
docker run -d \
  --name signaturehawk \
  -p 8000:8080 \
  -v $(pwd)/.keys:/app/.keys \
  -v $(pwd)/trust:/app/trust \
  martinlehnert/signaturehawk:latest
```

### Using Docker Compose

```bash
# Clone the repository
git clone https://github.com/MAOFTO/SignatureHawk.git
cd SignatureHawk

# Copy your certificates and keys
cp your-cert.pem .keys/myCert.pem
cp your-key.pem .keys/key.pem
cp your-chain.pem .keys/intermediate.pem

# Start the service
docker-compose -f docker-compose.prod.yml up -d
```

## 📋 Prerequisites

### Required Files
- **Leaf Certificate**: `.keys/myCert.pem` (your signing certificate)
- **Private Key**: `.keys/key.pem` (corresponding private key)
- **Intermediate Certificate**: `.keys/intermediate.pem` (certificate chain)
- **Root CA**: `.keys/root.pem` (optional, for validation)

### Certificate Requirements
- **RSA**: Minimum 2048 bits (3072+ recommended)
- **ECDSA**: P-256, P-384, or P-521 curves
- **Valid**: Not expired, digital signature capability

## 🔌 API Usage

### Health Check
```bash
curl http://localhost:8000/healthz
```

### Service Information
```bash
curl http://localhost:8000/api/v1/info
```

### Sign PDF
```bash
curl -X POST http://localhost:8000/api/v1/sign/ \
  -H "Content-Type: application/json" \
  -d '{
    "pdf_data": "base64_encoded_pdf",
    "profile": "B-T",
    "digest_algorithm": "sha256",
    "reason": "Document approval",
    "location": "Office",
    "contact_info": "signer@company.com"
  }'
```

### Multipart Upload
```bash
curl -X POST http://localhost:8000/api/v1/sign/ \
  -F "pdf_file=@document.pdf" \
  -F "profile=B-LTA" \
  -F "digest_algorithm=sha384" \
  -F "reason=Legal document signing"
```

## 🧪 Testing

### Run Tests Locally
```bash
# Install dependencies
pip install -r requirements.txt

# Run test suite
python -m pytest tests/ -v

# Run with coverage
python -m pytest tests/ --cov=app --cov-report=html
```

### Progressive API Testing
```bash
# Basic tests (20 combinations)
python test_progressive_api.py basic

# Medium tests (100 combinations)
python test_progressive_api.py medium

# Comprehensive tests (all combinations)
python test_progressive_api.py comprehensive
```

## 🔧 Configuration

### Environment Variables
```bash
# Certificate paths
CERT_PEM_PATH=.keys/myCert.pem
KEY_PEM_PATH=.keys/key.pem
TRUST_ANCHORS_DIR=/app/trust

# TSA Configuration
SIGNATUREHAWK_TSA_URL=https://freetsa.org/tsr
SIGNATUREHAWK_TSA_TIMEOUT=30

# Transfer Notes
TRANSFER_NOTE_ORGANIZATION=Your Company
TRANSFER_NOTE_STATEMENT=Digitally signed document
TRANSFER_NOTE_SERVER=your-server.com
```

### Docker Compose Configuration
```yaml
version: '3.8'
services:
  signaturehawk:
    image: martinlehnert/signaturehawk:latest
    ports:
      - "8000:8080"
    volumes:
      - ./.keys:/app/.keys
      - ./trust:/app/trust
    environment:
      - CERT_PEM_PATH=.keys/myCert.pem
      - KEY_PEM_PATH=.keys/key.pem
      - TRUST_ANCHORS_DIR=/app/trust
```

## 🚀 Deployment

### Production Deployment
```bash
# Build optimized image
docker build -t signaturehawk:prod .

# Run with production settings
docker run -d \
  --name signaturehawk-prod \
  -p 8000:8080 \
  -v /path/to/certs:/app/.keys:ro \
  -v /path/to/trust:/app/trust:ro \
  --restart unless-stopped \
  signaturehawk:prod
```

### Kubernetes Deployment
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: signaturehawk
spec:
  replicas: 3
  selector:
    matchLabels:
      app: signaturehawk
  template:
    metadata:
      labels:
        app: signaturehawk
    spec:
      containers:
      - name: signaturehawk
        image: martinlehnert/signaturehawk:latest
        ports:
        - containerPort: 8080
        volumeMounts:
        - name: certs
          mountPath: /app/.keys
          readOnly: true
        - name: trust
          mountPath: /app/trust
          readOnly: true
      volumes:
      - name: certs
        secret:
          secretName: signaturehawk-certs
      - name: trust
        configMap:
          name: signaturehawk-trust
```

### Portainer Management
```yaml
version: '3.8'
services:
  portainer:
    image: portainer/portainer-ce:latest
    container_name: portainer
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
    volumes:
      - /etc/localtime:/etc/localtime:ro
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - portainer_data:/data
    ports:
      - "9000:9000"
    networks:
      - portainer_network

  signaturehawk:
    image: martinlehnert/signaturehawk:latest
    container_name: signaturehawk-managed
    restart: unless-stopped
    ports:
      - "8000:8080"
    volumes:
      - ./.keys:/app/.keys:ro
      - ./trust:/app/trust:ro
    environment:
      - CERT_PEM_PATH=.keys/myCert.pem
      - KEY_PEM_PATH=.keys/key.pem
      - TRUST_ANCHORS_DIR=/app/trust
    networks:
      - portainer_network
    depends_on:
      - portainer

volumes:
  portainer_data:

networks:
  portainer_network:
    driver: bridge
```

## 🔍 Monitoring & Logging

### Health Checks
- **Endpoint**: `/healthz`
- **Checks**: API availability, signing service, certificates
- **Response**: JSON with status and details

### Logging
- **Format**: Structured JSON logging
- **Levels**: DEBUG, INFO, WARNING, ERROR
- **Features**: Request tracking, performance metrics, security events

### Metrics
- **Request Count**: Total API calls
- **Response Times**: Performance monitoring
- **Error Rates**: Failure tracking
- **Profile Usage**: PAdES profile statistics

## 🛡️ Security Features

- **Non-root User**: Container runs as `signaturehawk` user
- **Read-only Volumes**: Certificate files mounted read-only
- **Input Validation**: Comprehensive request validation
- **Error Sanitization**: Sensitive data masking in logs
- **Certificate Validation**: Key strength and validity checks

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **pyHanko**: Core PDF signing functionality
- **FastAPI**: Modern web framework
- **FreeTSA**: Timestamping service
- **PAdES**: PDF Advanced Electronic Signatures standard

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/MAOFTO/SignatureHawk/issues)
- **Documentation**: [API Documentation](http://localhost:8000/docs) (when running)
- **Email**: martin.lehnert@maofto.com

---

**Made with ❤️ by [MAOFTO](https://github.com/MAOFTO)**

