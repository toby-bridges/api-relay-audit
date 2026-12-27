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
        handshake = await client.initialize()
        tools = {t.name: t for t in (await client.list_tools()).tools}
        assert set(tools) == {"get_version", "check_compatibility", "summarize_relay_audit"}
        tool = tools["summarize_relay_audit"]
        info = await client.call_tool("get_version", {})
        manifest = json.loads((Path(__file__).resolve().parents[1] / "release-manifest.json").read_bytes())
        assert handshake.serverInfo.version == manifest["mcp"]["version"]
        assert info.structuredContent == manifest["mcp"]
        assert manifest["report_schema"] in info.structuredContent["supported_report_schemas"]
        for entry in tools.values():
            assert not entry.inputSchema["properties"]
            assert entry.annotations.readOnlyHint
        from api_relay_audit.reporter import Reporter

        generated = Reporter().to_dict(
            tool_version="v2.5.0", risk_level="MEDIUM",
            coverage={"skipped_steps": [], "risk_matrix_inconclusive_steps": ["Step 8 tool substitution"],
                      "crashed_steps": []},
        )
        assert generated["schema_version"] == manifest["report_schema"]
        path.write_text(json.dumps(generated))
        actual = await client.call_tool(tool.name, {})
        assert actual.structuredContent["coverage"]["risk_matrix_inconclusive_steps"] == [8]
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

        report["coverage"]["skipped_steps"].append("Step 15 PRIVATE")
        report["tool_version"] = "v2.5.0"
        path.write_text(json.dumps(report))
        check = await client.call_tool("check_compatibility", {})
        assert check.structuredContent["compatible"]
        assert check.structuredContent["engine_version"] == "v2.5.0"
        result = await client.call_tool(tool.name, {})
        assert result.structuredContent["coverage"]["skipped_steps"] == [11, 15]
        assert "PRIVATE" not in str(result)
        for schema in (2, True, "PRIVATE"):
            path.write_text(json.dumps(dict(report, schema_version=schema)))
            check = await client.call_tool("check_compatibility", {})
            if type(schema) is int:
                assert check.structuredContent["reason"] == "unsupported_schema"
                assert not check.structuredContent["compatible"]
            else:
                assert check.isError
            assert "PRIVATE" not in str(check)
            assert (await client.call_tool(tool.name, {})).isError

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
