FROM python:3.11-slim

WORKDIR /app

# Install system dependencies for grpcio
RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc python3-dev && \
    rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY velociraptor_api.py .
COPY mcp_velociraptor_bridge.py .

# Default environment variables
ENV VELOCIRAPTOR_API_CONFIG=/config/api_client.yaml
ENV MCP_TRANSPORT=sse
ENV MCP_HOST=0.0.0.0
ENV MCP_PORT=8088

EXPOSE 8088

CMD ["python", "mcp_velociraptor_bridge.py"]
