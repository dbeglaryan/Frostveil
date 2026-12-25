FROM python:3.12-slim

LABEL maintainer="Frostveil Contributors"
LABEL description="FrostVeil, a browser forensics toolkit"
LABEL version="2.2.0"

# Security: run as non-root
RUN groupadd -r frostveil && useradd -r -g frostveil -m frostveil

WORKDIR /opt/frostveil

# Copy source
COPY modules/ modules/
COPY ui/ ui/
COPY plugins/ plugins/
COPY main.py server.py pyproject.toml README.md LICENSE ./
COPY tests/ tests/

# No dependencies to install, only Python itself

# Create output directory
RUN mkdir -p /output && chown frostveil:frostveil /output

USER frostveil

# The log and the case files are written to the current folder
WORKDIR /output

# Default: show help
# The program looks for browsers in every folder under /home, so mount a copy of
# a Linux home folder there. The dashboard (server.py) is a separate entry point.
ENTRYPOINT ["python", "/opt/frostveil/main.py"]
CMD ["--help"]

# Usage examples:
#   docker build -t frostveil .
#   docker run -v /path/to/home/copy:/home/case:ro -v $(pwd)/output:/output frostveil --full --format json --out evidence.json
#   # open that case (the folder "output" must be writable for the container's user):
#   docker run -p 127.0.0.1:8080:8080 -v $(pwd)/output:/output --entrypoint python \
#     frostveil /opt/frostveil/server.py --data evidence.json --bind 0.0.0.0 --no-open
