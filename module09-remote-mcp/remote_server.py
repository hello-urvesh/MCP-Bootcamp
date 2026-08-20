import os
from fastmcp import FastMCP
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier   # (1) auth import
from expenses import register_tools

TOKEN = os.environ["EXPENSE_TOKEN"]                                  # (2) secret from env
auth = StaticTokenVerifier(                                          # (3) token verifier
    tokens={TOKEN: {"client_id": "team", "scopes": ["expense"]}},
    required_scopes=["expense"],
)

mcp = FastMCP("Expense Tracker", auth=auth)   # (4) same server, now authenticated
register_tools(mcp)                            # SAME four tools, unchanged

if __name__ == "__main__":
    # (5) Streamable HTTP instead of STDIO. TLS and headers are added by Caddy at the edge.
    mcp.run(transport="http", host="0.0.0.0", port=8000, path="/mcp")