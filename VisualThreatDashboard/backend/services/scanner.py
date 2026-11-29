"""
Scanning service dispatcher — routes scan requests to modular scanner implementations.
"""

from typing import Dict, Any, Optional

from ..scanners import scanner_registry, ScannerOutput
from ..security.target_validation import sanitize_and_validate_target


def sanitize_target(target: str) -> str:
    """Validate and sanitize scan target."""
    return sanitize_and_validate_target(target)


async def dispatch_scan(tool: str, target: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Route scan job to registered scanner module and return normalized dict."""
    scanner_inst = scanner_registry.get(tool)

    if not scanner_inst:
        return {
            "raw_output": f"Unknown scanner tool: '{tool}'",
            "parsed_result": {"error": "unknown_tool"},
            "threat_score": 0.0,
            "risk_level": "Low",
            "findings": [],
        }

    output: ScannerOutput = await scanner_inst.scan(target, options)

    return {
        "raw_output": output.raw_output,
        "parsed_result": output.parsed_result,
        "threat_score": output.threat_score,
        "risk_level": output.risk_level,
        "findings": [f.model_dump() for f in output.findings],
        "duration_seconds": output.duration_seconds,
        "status": output.status,
    }
