# Hardened Sandbox Image for the Guarded AI Coding Agent (Layer 4)
# Pattern: pre-bake every dependency at build time so the container can run with `--network none`.

FROM python:3.12-slim

# Prevent Python from writing .pyc files (required when running with --read-only)
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# git is needed for the agent's read-only `git status/diff/log/show` tool
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

# Pre-bake the target project's test dependencies (the "--network none" production catch).
# Add your project's packages to sandbox-requirements.txt, then rebuild the image.
COPY sandbox-requirements.txt /tmp/sandbox-requirements.txt
RUN pip install -r /tmp/sandbox-requirements.txt && rm /tmp/sandbox-requirements.txt

# Create an unprivileged non-root user (never run an AI agent as root!)
RUN useradd --create-home --shell /usr/sbin/nologin --uid 10001 agentuser

WORKDIR /app

# Copy only the agent runtime code, owned by root so the agent user cannot modify it
COPY src/ /app/src/

# Workspace mount point where the target project is mounted
RUN mkdir -p /workspace && chown agentuser:agentuser /workspace

USER agentuser

ENTRYPOINT ["python3", "-m", "src.main"]
CMD ["--demo", "all", "--workspace", "/workspace"]
