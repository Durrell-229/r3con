FROM python:3.11-slim

LABEL name="dark-eye" version="7.4.0" description="dark-eye v7.4.0 stable offline-first security research toolkit"

# Install system dependencies for all domains
RUN apt-get update && apt-get install -y --no-install-recommends \
    binutils \
    file \
    strings \
    objdump \
    readelf \
    nm \
    hexdump \
    upx-ucl \
    binwalk \
    exiftool \
    tshark \
    tcpdump \
    nmap \
    git \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Optional tools (may not be available in slim, try)
RUN apt-get update && apt-get install -y --no-install-recommends \
    radare2 \
    gdb \
    strace \
    ltrace \
    || echo "Some optional tools not available"

# Create app directory
WORKDIR /app

# Copy requirements
COPY requirements.txt pyproject.toml setup.py README.md ./
COPY cli/ ./cli/
COPY core/ ./core/
COPY modules/ ./modules/
COPY config.yaml config.pro.yaml ./

# Install Python dependencies
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -e . && \
    pip install --no-cache-dir \
        capstone \
        pefile \
        yara-python \
        requests \
        markdown \
        lief \
        rich \
        click

# Optional: angr, z3 (heavy)
RUN pip install --no-cache-dir angr z3-solver || echo "angr/z3 optional, skipping"

# Create dark-eye user
RUN useradd -m -s /bin/bash dark-eye && \
    mkdir -p /home/dark-eye/.dark-eye/cache /home/dark-eye/.dark-eye/yara /home/dark-eye/.dark-eye/reports && \
    chown -R dark-eye:dark-eye /home/dark-eye /app

USER dark-eye
WORKDIR /home/dark-eye

# Environment
ENV PYTHONPATH=/app
ENV GHIDRA_HOME=/opt/ghidra
ENV DARK_EYE_NO_COLOR=0

# Entry point
ENTRYPOINT ["python", "-m", "cli.main"]
CMD ["--help"]

# Labels for metadata
LABEL org.opencontainers.image.title="dark-eye" \
      org.opencontainers.image.description="Unified offline-first security toolkit - Binary, Malware, Network, Web, Cloud, Container" \
      org.opencontainers.image.version="7.4.0" \
      org.opencontainers.image.authors="dark-eye contributors" \
      org.opencontainers.image.source="https://github.com/Durrell-229/r3con"
