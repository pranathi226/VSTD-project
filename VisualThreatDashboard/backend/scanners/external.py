"""
External CLI tool framework for the URL Security Scanner.

Provides availability detection, safe (shell-free) subprocess execution with
hard timeouts, and a common abstract contract that every external scanning
engine (ZAP, Nuclei, Nikto, Wapiti, SSLyze, testssl.sh, WhatWeb, DNSRecon,
Subfinder, HTTPx) implements.

Design goals
------------
* Never fake a result: if a tool is not installed, the scan reports the tool as
  ``unavailable`` rather than inventing findings.
* Never crash the scan: a tool failure degrades to an ``failed`` tool result and
  the remaining engines still produce a report.
* No shell interpolation: arguments are passed as a list to avoid command
  injection.
"""

from __future__ import annotations

import asyncio
import shutil
import time
from typing import Any, Dict, List, Optional, Tuple

from ..config import settings
from .base import BaseScanner, ScannerOutput, NormalizedFinding

# Cache of resolved binary paths (and misses) to avoid repeated PATH scans.
_BINARY_CACHE: Dict[str, Optional[str]] = {}
_VERSION_CACHE: Dict[str, Optional[str]] = {}


def resolve_binary(candidates: List[str]) -> Optional[str]:
    """Return the first executable found on PATH for any candidate name."""
    for name in candidates:
        if name in _BINARY_CACHE:
            found = _BINARY_CACHE[name]
        else:
            found = shutil.which(name)
            _BINARY_CACHE[name] = found
        if found:
            return found
    return None


class ExternalToolScanner(BaseScanner):
    """Base class for scanners that wrap an external command-line tool."""

    name: str = "external"
    description: str = "External security tool"
    binaries: List[str] = []
    version_args: List[str] = ["--version"]
    #: True when the tool performs intrusive / active testing.
    requires_authorization: bool = False
    #: Higher values run later; used to keep destructive tools last.
    order: int = 100

    # ── availability ──
    def binary_path(self) -> Optional[str]:
        return resolve_binary(self.binaries)

    def is_available(self) -> bool:
        return self.binary_path() is not None

    def version(self) -> Optional[str]:
        binary = self.binary_path()
        if not binary:
            return None
        if binary in _VERSION_CACHE:
            return _VERSION_CACHE[binary]
        version_str: Optional[str] = None
        try:
            import subprocess
            proc = subprocess.run(
                [binary, *self.version_args],
                capture_output=True, text=True, timeout=10,
            )
            text = (proc.stdout or "") + (proc.stderr or "")
            first_line = text.strip().splitlines()[0] if text.strip() else None
            version_str = first_line[:120] if first_line else None
        except Exception:
            version_str = None
        _VERSION_CACHE[binary] = version_str
        return version_str

    # ── command construction / parsing (implemented by subclasses) ──
    def build_command(self, target: str, options: Dict[str, Any]) -> List[str]:
        raise NotImplementedError

    def parse_output(
        self, stdout: str, stderr: str, target: str, options: Dict[str, Any]
    ) -> Tuple[Dict[str, Any], List[NormalizedFinding]]:
        raise NotImplementedError

    def _unavailable(self, target: str, start: float) -> ScannerOutput:
        msg = (
            f"Tool '{self.name}' is not installed or not on PATH "
            f"(looked for: {', '.join(self.binaries)}). It was NOT executed."
        )
        return ScannerOutput(
            scanner_name=self.name,
            target=target,
            status="unavailable",
            raw_output=msg,
            parsed_result={"available": False, "binaries": self.binaries},
            findings=[],
            threat_score=0.0,
            risk_level="Informational",
            duration_seconds=time.time() - start,
            error_message=msg,
        )

    async def _run(self, cmd: List[str], timeout: int) -> Tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
            raise TimeoutError(f"Tool exceeded the {timeout}s timeout and was terminated.")
        return (
            proc.returncode or 0,
            (stdout_b or b"").decode("utf-8", errors="replace"),
            (stderr_b or b"").decode("utf-8", errors="replace"),
        )

    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ScannerOutput:
        start = time.time()
        options = options or {}

        if not self.is_available():
            return self._unavailable(target, start)

        cmd = self.build_command(target, options)
        timeout = int(options.get("tool_timeout") or settings.URL_SCAN_TOOL_TIMEOUT_SECONDS)

        try:
            returncode, stdout, stderr = await self._run(cmd, timeout)
        except TimeoutError as exc:
            return ScannerOutput(
                scanner_name=self.name, target=target, status="timeout",
                raw_output="", parsed_result={"available": True, "command": cmd},
                findings=[], threat_score=0.0, risk_level="Informational",
                duration_seconds=time.time() - start, error_message=str(exc),
            )
        except FileNotFoundError as exc:
            return self._unavailable(target, start) if False else ScannerOutput(
                scanner_name=self.name, target=target, status="unavailable",
                raw_output=str(exc), parsed_result={"available": False},
                findings=[], threat_score=0.0, risk_level="Informational",
                duration_seconds=time.time() - start, error_message=str(exc),
            )
        except Exception as exc:  # pragma: no cover - defensive
            return ScannerOutput(
                scanner_name=self.name, target=target, status="failed",
                raw_output="", parsed_result={"available": True, "command": cmd},
                findings=[], threat_score=0.0, risk_level="Informational",
                duration_seconds=time.time() - start, error_message=str(exc),
            )

        try:
            parsed, findings = self.parse_output(stdout, stderr, target, options)
        except Exception as exc:  # parsing failed but tool ran
            parsed, findings = {"parse_error": str(exc)}, []

        parsed.setdefault("available", True)
        parsed.setdefault("command", cmd)
        parsed.setdefault("returncode", returncode)

        # A non-zero return code with no findings is still a *completed* run;
        # many scanners exit non-zero simply because findings were present.
        status = "completed"
        error_message = None
        if returncode != 0 and not findings and not stdout.strip():
            status = "failed"
            error_message = (stderr or "").strip()[:1000] or f"Exited with code {returncode}"

        score = _score_from_findings(findings)
        return ScannerOutput(
            scanner_name=self.name,
            target=target,
            status=status,
            raw_output=(stdout or "") + (("\n[stderr]\n" + stderr) if stderr else ""),
            parsed_result=parsed,
            findings=findings,
            threat_score=score,
            risk_level=_risk_level_for_score(score),
            duration_seconds=time.time() - start,
            error_message=error_message,
        )


_SEVERITY_WEIGHT = {"critical": 25.0, "high": 12.0, "medium": 5.0, "low": 1.5, "informational": 0.0}


def _score_from_findings(findings: List[NormalizedFinding]) -> float:
    total = sum(
        _SEVERITY_WEIGHT.get((f.severity or "").lower(), 1.0) for f in findings
    )
    return min(round(total, 1), 100.0)


def _risk_level_for_score(score: float) -> str:
    if score >= 70:
        return "Critical"
    if score >= 45:
        return "High"
    if score >= 20:
        return "Medium"
    if score > 0:
        return "Low"
    return "Informational"
