from fastmcp import FastMCP
from expenses import register_tools

mcp = FastMCP("Expense Tracker")          # no auth: it trusts the local user who launched it
register_tools(mcp)                        # the four expense tools

if __name__ == "__main__":
    mcp.run()                              # STDIO: the host starts this file as a subprocess