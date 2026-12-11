import logging
import os
import sys

from app.config import get_settings
from app.mcp_server.server import mcp

logging.basicConfig(level=logging.INFO, stream=sys.stderr)  # stdout is the protocol channel for stdio

if __name__ == "__main__":
    settings = get_settings()
    transport = os.getenv("MCP_SERVER_TRANSPORT", "stdio")
    if transport == "stdio":
        mcp.run("stdio")
    else:  # "streamable-http": deploy as its own service, put TLS + network policy in front of it
        mcp.run("streamable-http", host=os.getenv("HOST", "0.0.0.0"), port=int(os.getenv("PORT", "8001")))
