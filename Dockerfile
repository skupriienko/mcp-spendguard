# Multi-stage Dockerfile for Enterprise MCP Trust & Runaway Spend Guard
FROM rust:1.85-slim AS rust-builder
WORKDIR /build/rust
COPY rust/ .
RUN cargo build --release

FROM python:3.12-slim AS runtime
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY --from=rust-builder /build/rust/target/release/mcp-trust-guard-rs /usr/local/bin/mcp-trust-guard-rs
COPY pyproject.toml setup.py README.md LICENSE ./
COPY src/ ./src/
RUN pip install --no-cache-dir ".[api]"

EXPOSE 8080
ENTRYPOINT ["mcp-trust-guard"]
CMD ["benchmark", "--json"]
