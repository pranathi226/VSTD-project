"""
AI-assisted risk assessment via Google Gemini.

Feeds normalized findings to a Gemini model and asks it to (a) summarise the
security posture and (b) prioritise the findings with a rationale and a concrete
remediation step each. Output is strictly validated JSON.

Reliability contract: if the API key is absent, the model is unreachable, the
quota is exhausted or the response cannot be parsed, the call degrades to
``status="unavailable"`` and the caller falls back to a deterministic heuristic
assessment. AI output is **never fabricated or cached across failures**.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import httpx

from ..config import settings

# Preferred model order: the configured model first, then broadly-available
# fallbacks so a retired/overloaded model never disables the feature.
_FALLBACK_MODELS = [
    "gemini-flash-lite-latest",
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
    "gemini-flash-latest",
]

_SEVERITIES = {"critical", "high", "medium", "low", "informational"}


@dataclass
class AIAssessmentResult:
    """Outcome of a single AI assessment attempt."""

    status: str = "disabled"  # applied | unavailable | disabled
    model: Optional[str] = None
    summary: Optional[str] = None
    prioritization: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.status == "applied"


def _extract_json(text: str) -> Optional[dict]:
    """Parse a JSON object out of a model response, tolerating code fences."""
    if not text:
        return None
    text = text.strip()
    # Strip markdown fences if present.
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL)
    if fence:
        text = fence.group(1).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Fall back to the outermost {...} block.
        start, end = text.find("{"), text.rfind("}")
        if start != -1 and end != -1 and end > start:
            try:
                return json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                return None
    return None


class GeminiRiskAnalyst:
    """Thin, defensive wrapper around the Gemini ``generateContent`` API."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else settings.GEMINI_API_KEY
        self.model = model or settings.GEMINI_MODEL
        self.base_url = (base_url or settings.GEMINI_API_URL).rstrip("/")
        self.timeout = timeout or settings.AI_ASSESSMENT_TIMEOUT_SECONDS

    @property
    def configured(self) -> bool:
        return bool(self.api_key) and settings.AI_ASSESSMENT_ENABLED

    def _models(self) -> List[str]:
        ordered = [self.model] + _FALLBACK_MODELS
        seen, out = set(), []
        for m in ordered:
            if m and m not in seen:
                seen.add(m)
                out.append(m)
        return out

    @staticmethod
    def _build_prompt(findings: List[Dict[str, Any]], context: Dict[str, Any]) -> str:
        payload = {"context": context, "findings": findings}
        return (
            "You are a defensive security analyst supporting an internal SOC "
            "vulnerability-management workflow. You are given normalized findings "
            "from an authorized scan of the operator's own network.\n\n"
            "Task:\n"
            "1. Write a concise executive summary (2-4 sentences) of the overall "
            "security posture.\n"
            "2. Prioritise the findings, most urgent first. For each finding "
            "return its exact title, a priority label (P1 highest .. P4 lowest), a "
            "normalized severity (Critical, High, Medium, Low or Informational), a "
            "one-sentence risk rationale and a concrete remediation step.\n\n"
            "Respond with ONLY a JSON object of this exact shape:\n"
            '{"summary": "<string>", "prioritized_findings": ['
            '{"title": "<string>", "priority": "P1", "severity": "High", '
            '"rationale": "<string>", "remediation": "<string>"}]}\n\n'
            f"Scan data:\n{json.dumps(payload, default=str)[:20000]}"
        )

    async def _generate(self, model: str, prompt: str) -> tuple[Optional[dict], Optional[str]]:
        """Call generateContent for one model. Returns (parsed, error)."""
        url = f"{self.base_url}/models/{model}:generateContent"
        body = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {
                "temperature": 0.2,
                "responseMimeType": "application/json",
            },
        }
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(url, params={"key": self.api_key}, json=body)
        except httpx.HTTPError as exc:
            return None, f"network error: {exc}"

        if resp.status_code != 200:
            return None, f"HTTP {resp.status_code}: {resp.text[:200]}"

        try:
            data = resp.json()
            text = data["candidates"][0]["content"]["parts"][0]["text"]
        except (KeyError, IndexError, ValueError) as exc:
            return None, f"unexpected response shape: {exc}"

        parsed = _extract_json(text)
        if parsed is None:
            return None, "response was not valid JSON"
        return parsed, None

    async def assess(
        self,
        findings: List[Dict[str, Any]],
        context: Optional[Dict[str, Any]] = None,
    ) -> AIAssessmentResult:
        """Run an AI assessment over the given findings (best-effort)."""
        if not settings.AI_ASSESSMENT_ENABLED:
            return AIAssessmentResult(status="disabled", error="AI assessment disabled")
        if not self.api_key:
            return AIAssessmentResult(status="unavailable", error="GEMINI_API_KEY not configured")
        if not findings:
            return AIAssessmentResult(status="disabled", error="no findings to assess")

        findings = findings[: settings.AI_ASSESSMENT_MAX_FINDINGS]
        prompt = self._build_prompt(findings, context or {})

        last_error: Optional[str] = None
        for model in self._models():
            parsed, error = await self._generate(model, prompt)
            if parsed is None:
                last_error = error
                continue

            summary = parsed.get("summary")
            raw_items = parsed.get("prioritized_findings") or []
            prioritization: List[Dict[str, Any]] = []
            for item in raw_items:
                if not isinstance(item, dict) or not item.get("title"):
                    continue
                severity = str(item.get("severity", "Medium")).strip().capitalize()
                if severity.lower() not in _SEVERITIES:
                    severity = "Medium"
                prioritization.append(
                    {
                        "title": str(item["title"]).strip(),
                        "priority": str(item.get("priority", "")).strip() or None,
                        "severity": severity,
                        "rationale": str(item.get("rationale", "")).strip(),
                        "remediation": str(item.get("remediation", "")).strip(),
                    }
                )

            return AIAssessmentResult(
                status="applied",
                model=model,
                summary=(summary or "").strip() or None,
                prioritization=prioritization,
            )

        return AIAssessmentResult(status="unavailable", error=last_error or "all models failed")
