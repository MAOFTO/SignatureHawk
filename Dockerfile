# syntax=docker/dockerfile:1
FROM python:3.12-slim

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1 
ENV PYTHONUNBUFFERED=1

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy requirements and install Python dependencies
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY app ./app

# Create non-root user for security
RUN groupadd -r signaturehawk && useradd -r -g signaturehawk signaturehawk
RUN chown -R signaturehawk:signaturehawk /app
USER signaturehawk:signaturehawk

# Expose port
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8080/healthz || exit 1

# Start the application
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]

# Labels for Docker Hub
LABEL org.opencontainers.image.title="SignatureHawk"
LABEL org.opencontainers.image.description="Drop-in Docker REST API that seals PDFs with PAdES/LTV—TR-RESISCAN savvy, TSA-smart"
LABEL org.opencontainers.image.version="1.0.0"
LABEL org.opencontainers.image.vendor="MAOFTO"
LABEL org.opencontainers.image.source="https://github.com/MAOFTO/SignatureHawk"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.authors="Martin Lehnert <martin.lehnert@maofto.com>"
