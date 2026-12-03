# Hardened Sandbox Image for the Guarded AI Coding Agent
# Pattern: Pre-bake all dependencies at build time so runtime runs with `--network none`

FROM python:3.12-slim

# Prevent Python from writing .pyc files (required when running with --read-only)
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Create an unprivileged non-root user (never run an AI agent as root!)
RUN useradd --create-home --shell /usr/sbin/nologin --uid 10001 agentuser

WORKDIR /app

# Copy only the agent runtime code (read-only inside the container)
COPY src/ /app/src/

# Workspace mount point where the target project is mounted
RUN mkdir -p /workspace && chown -R agentuser:agentuser /app /workspace

USER agentuser

ENTRYPOINT ["python3", "-m", "src.main"]
CMD ["--demo", "all", "--workspace", "/workspace"]
