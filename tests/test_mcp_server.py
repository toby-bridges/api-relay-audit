"""Exercise the optional MCP server through its stdio interface."""

import asyncio
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("mcp")
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def test_local_report_tool(tmp_path):
    asyncio.run(check_stdio(tmp_path / "private-report.json"))


async def check_stdio(path):
    params = StdioServerParameters(
        command=sys.executable,
        args=[str(Path(__file__).resolve().parents[1] / "mcp_server.py")],
        env={"API_RELAY_AUDIT_REPORT": str(path)},
    )
    async with stdio_client(params) as streams, ClientSession(*streams) as client:
        await client.initialize()
        tool, = (await client.list_tools()).tools
        assert tool.name == "summarize_relay_audit"
        assert not tool.inputSchema["properties"]
        assert tool.annotations.readOnlyHint
        report = {
            "schema_version": 1, "report_type": "audit", "risk_level": "LOW",
            "markdown": "PRIVATE", "target": "PRIVATE",
            "coverage": {
                "skipped_steps": ["Step 11 web3 injection"],
                "risk_matrix_inconclusive_steps": [],
                "crashed_steps": [],
            },
        }
        path.write_text(json.dumps(report))
        result = await client.call_tool(tool.name, {})
        assert not result.isError
        assert result.structuredContent["coverage"]["skipped_steps"] == [11]
        assert result.structuredContent["risk_level"] == "LOW"
        assert "PRIVATE" not in str(result)

        report.update(report_type="connectivity", coverage=None, risk_level=None,
                      connectivity={"success": False})
        path.write_text(json.dumps(report))
        result = await client.call_tool(tool.name, {})
        assert result.structuredContent == {
            "report_type": "connectivity", "success": False,
            "risk_level": None, "coverage": None,
        }
        for invalid in ("PRIVATE", "{}", json.dumps(dict(report, risk_level="PRIVATE"))):
            path.write_text(invalid)
            result = await client.call_tool(tool.name, {})
            assert result.isError
            assert "PRIVATE" not in str(result)
            assert str(path) not in str(result)
