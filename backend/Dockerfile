# Not tested: no image has been built yet (Docker is not installed on the build machine). See docker-compose.yml.
# DECTOVAR API. Build context: backend/.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
RUN useradd --system --uid 10001 --home-dir /app dectovar

# Dependencies first, so code changes do not reinstall them. The package is installed in editable mode on purpose:
# dectovar locates alembic.ini, alembic/ and data/ next to itself (/app), as in a native checkout.
COPY pyproject.toml constraints.txt ./
RUN mkdir dectovar && touch dectovar/__init__.py && pip install -c constraints.txt -e . && rm -rf dectovar
COPY alembic.ini ./
COPY alembic ./alembic
COPY dectovar ./dectovar
RUN mkdir -p data && chown -R dectovar:dectovar data

USER dectovar
ENV HOST=0.0.0.0 PORT=8000
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=2).status == 200 else 1)"
# Migrate (idempotent), then serve with one worker. The live capture sensor is not part of this image: it needs
# root and the host's interfaces, which a container on macOS cannot see (docs/ARCHITECTURE.md).
CMD ["sh", "-c", "python -m dectovar.cli migrate && exec python -m dectovar.serve"]
