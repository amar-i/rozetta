FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive

# Install RE tools
RUN apt-get update && apt-get install -y \
    libseccomp2 \
    binwalk \
    binutils \
    strace \
    ltrace \
    file \
    xxd \
    gcc \
    gcc-mingw-w64-x86-64 \
    yara \
    git \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Optional distro tools vary by Debian release.
RUN apt-get update && for tool in radare2 upx-ucl; do \
    if apt-cache show "$tool" >/dev/null 2>&1; then apt-get install -y "$tool"; fi; done

WORKDIR /app
COPY pyproject.toml README.md ./
COPY rozetta rozetta
COPY challenges challenges
RUN pip install --no-cache-dir ".[solve]" && useradd --create-home rozetta
ENV ROZETTA_CONTAINER=1
USER rozetta

ENTRYPOINT ["rozetta"]
CMD ["--help"]
