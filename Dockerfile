# Pinned by digest so every build uses the exact same base image; Dependabot proposes updates.
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
RUN apt-get update && apt-get install -y --no-install-recommends systemd && rm -rf /var/lib/apt/lists/*
# Run as an unprivileged user with a fixed UID/GID, so host folders can grant it access by number.
RUN groupadd --gid 10001 doctor && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin doctor
# HOME on /tmp: the root filesystem is read-only, and libraries (e.g. Apprise) may write small caches there.
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY app.py integrations.py util.py ./
USER doctor
EXPOSE 8765
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8765/health')"
CMD ["python", "app.py"]
