FROM python:3.11-slim

WORKDIR /app
RUN pip install --no-cache-dir mcp-proxy

COPY . .

ENV PYTHONPATH=/app/src
ENTRYPOINT ["mcp-proxy", "--", "python3", "vision.py", "mcp"]
