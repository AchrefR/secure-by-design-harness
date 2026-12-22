import asyncio
from fastmcp import Client

from harness.mcp_server import mcp


async def main():
    async with Client(mcp) as client:
        tools = await client.list_tools()
        print("Outils :", [t.name for t in tools])

        res = await client.call_tool(
            "enumerate_stride_threats",
            {"architecture": "examples/shop-vulnerable/architecture.yaml"},
        )
        data = res.data
        print("Menaces :", len(data["threats"]))


asyncio.run(main())