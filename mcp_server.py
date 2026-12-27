# /// script
# requires-python = ">=3.10"
# dependencies = ["mcp==1.30.0"]
# ///
"""Read a single operator-selected API Relay Audit report over MCP stdio."""

import json
import os
import re
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

MCP_VERSION = "1.1.0"
SUPPORTED_SCHEMAS = [1]
server = FastMCP("API Relay Audit")
# The pinned FastMCP constructor has no version parameter. Set the stdio
# handshake explicitly so clients see the adapter version, not the SDK's.
server._mcp_server.version = MCP_VERSION
COVERAGE_FIELDS = ("skipped_steps", "risk_matrix_inconclusive_steps", "crashed_steps")


def step_numbers(labels: list) -> list[int]:
    if not isinstance(labels, list):
        raise ValueError
    numbers = []
    for label in labels:
        match = re.match(r"Step ([1-9][0-9]*)\b", label)
        if not match:
            raise ValueError
        numbers.append(int(match[1]))
    return numbers


def summarize(report: dict) -> dict:
    kind = report["report_type"]
    risk = report["risk_level"]
    coverage = report["coverage"]
    if kind == "connectivity":
        success = report["connectivity"]["success"]
        if type(success) is not bool or risk is not None or coverage is not None:
            raise ValueError
        return {"report_type": kind, "success": success, "risk_level": None, "coverage": None}
    if kind != "audit" or risk not in ("LOW", "MEDIUM", "HIGH", None):
        raise ValueError
    return {
        "report_type": kind,
        "risk_level": risk,
        "coverage": {key: step_numbers(coverage[key]) for key in COVERAGE_FIELDS},
    }


READ_ONLY = ToolAnnotations(readOnlyHint=True, openWorldHint=False)


@server.tool(annotations=READ_ONLY)
def get_version() -> dict[str, Any]:
    """Return this adapter's version and supported report schemas, without reading files."""
    return {"version": MCP_VERSION, "supported_report_schemas": SUPPORTED_SCHEMAS}


def read_report() -> dict:
    filename = os.environ.get("API_RELAY_AUDIT_REPORT")
    if not filename:
        raise ValueError("Set API_RELAY_AUDIT_REPORT to a local JSON report.")
    try:
        path = Path(filename)
        if not path.is_file():
            raise ValueError
        with path.open("rb") as stream:
            data = stream.read(16 * 1024 * 1024 + 1)
        if len(data) > 16 * 1024 * 1024:
            raise ValueError
        report = json.loads(data.decode("utf-8"))
        if not isinstance(report, dict) or type(report.get("schema_version")) is not int:
            raise ValueError
        return report
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        raise ValueError("Expected a readable versioned JSON report up to 16 MiB.") from None


@server.tool(annotations=READ_ONLY)
def check_compatibility() -> dict[str, Any]:
    """Validate the configured report against this reader, without returning raw evidence."""
    report = read_report()
    schema = report["schema_version"]
    result = {**get_version(), "report_schema": schema, "compatible": False}
    engine = report.get("tool_version")
    if isinstance(engine, str) and re.fullmatch(r"v?[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", engine):
        result["engine_version"] = engine
    if schema not in SUPPORTED_SCHEMAS:
        return {**result, "reason": "unsupported_schema"}
    try:
        summarize(report)
    except (ValueError, TypeError, KeyError):
        return {**result, "reason": "invalid_report"}
    return {**result, "compatible": True}


@server.tool(annotations=READ_ONLY)
def summarize_relay_audit() -> dict[str, Any]:
    """Read the configured local report. Coverage lists contain step numbers.
    Skipped, inconclusive and crashed steps are gaps. Null risk means unrated.
    """
    report = read_report()
    if report["schema_version"] not in SUPPORTED_SCHEMAS:
        raise ValueError("Unsupported report schema. Check adapter compatibility.")
    try:
        return summarize(report)
    except (ValueError, TypeError, KeyError):
        raise ValueError("Invalid report fields.") from None


if __name__ == "__main__":
    server.run(transport="stdio")
