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

server = FastMCP("API Relay Audit")
COVERAGE_FIELDS = ("skipped_steps", "risk_matrix_inconclusive_steps", "crashed_steps")


def step_numbers(labels: list) -> list[int]:
    if not isinstance(labels, list):
        raise ValueError
    numbers = []
    for label in labels:
        match = re.match(r"Step ([1-9]|1[0-4])\b", label)
        if not match:
            raise ValueError
        numbers.append(int(match[1]))
    return numbers


def summarize(report: dict) -> dict:
    if type(report["schema_version"]) is not int or report["schema_version"] != 1:
        raise ValueError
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


@server.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
def summarize_relay_audit() -> dict[str, Any]:
    """Read the configured local report. Coverage lists contain step numbers.
    Skipped, inconclusive and crashed steps are gaps. Null risk means unrated.
    """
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
        return summarize(json.loads(data.decode("utf-8")))
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        raise ValueError("Expected a readable schema v1 JSON report up to 16 MiB.") from None


if __name__ == "__main__":
    server.run(transport="stdio")
