# git-dumper itself, containerized so changes can be tested without a
# local Python/uv/deps setup.
FROM python:3.12-slim

# uv for dependency management (static binary copied from the official image).
COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv

RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install dependencies from the locked environment first (better layer caching),
# then the project itself.
COPY pyproject.toml uv.lock README.md git_dumper.py /app/
RUN uv sync --frozen

ENTRYPOINT ["uv", "run", "--no-sync", "git-dumper"]
