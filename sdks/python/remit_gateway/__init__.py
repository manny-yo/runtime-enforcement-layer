"""REMIT Capability Enforcement Gateway — Python SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional
import httpx


class RemitViolation(Exception):
    def __init__(self, reasoning: str, verdict: str = "block", risk_score: float = 1.0):
        self.reasoning = reasoning
        self.verdict = verdict
        self.risk_score = risk_score
        super().__init__(reasoning)


@dataclass
class Action:
    tool: str
    operation: str = "GET"
    resource: str = ""
    agent_id: str = ""
    intent: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    risk_context: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "intent": self.intent,
            "tool": self.tool,
            "operation": self.operation,
            "resource": self.resource,
            "params": self.params,
            "risk_context": self.risk_context,
        }


@dataclass
class EnforceResult:
    decision: str
    executed: bool
    reason: str
    risk_score: float
    action_id: str
    event_id: str = ""
    policy_version: str = ""
    passport_version: str = ""

    def execute(self, broker: Callable[..., Any], *args, **kwargs) -> Any:
        if not self.executed:
            raise RemitViolation(self.reason, self.decision, self.risk_score)
        return broker(*args, **kwargs)


@dataclass
class InterceptResult:
    action_id: str
    verdict: str
    risk_score: float
    reasoning: str
    executed: bool
    event_id: str = ""
    capability: str = ""

    def execute(self, broker: Callable[..., Any], *args, **kwargs) -> Any:
        if not self.executed:
            raise RemitViolation(self.reasoning, self.verdict, self.risk_score)
        return broker(*args, **kwargs)


class RemitClient:
    def __init__(
        self,
        gateway_url: str = "http://localhost:8443",
        organisation_id: str = "",
        session_id: str = "",
        passport_id: Optional[str] = None,
        token_jwt: Optional[str] = None,
        cert: Optional[tuple[str, str]] = None,
        verify: bool | str = True,
        signing_secret: Optional[str] = None,
    ):
        self.gateway_url = gateway_url.rstrip("/")
        self.organisation_id = organisation_id
        self.session_id = session_id
        self.passport_id = passport_id
        self.token_jwt = token_jwt
        self.signing_secret = signing_secret
        self._client_kwargs: dict[str, Any] = {"verify": verify, "timeout": 10.0}
        if cert:
            self._client_kwargs["cert"] = cert

    async def enforce_async(self, action: Action) -> EnforceResult:
        payload = {
            "action": action.to_dict(),
            "organisation_id": self.organisation_id,
            "session_id": self.session_id,
            "passport_id": self.passport_id,
            "token_jwt": self.token_jwt,
        }
        headers = self._sign_headers(payload)
        async with httpx.AsyncClient(**self._client_kwargs) as client:
            resp = await client.post(f"{self.gateway_url}/v1/enforce", json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            return EnforceResult(
                decision=data["decision"],
                executed=data["executed"],
                reason=data["reason"],
                risk_score=data.get("risk_score", 0),
                action_id=data.get("action_id", ""),
                event_id=data.get("event_id", ""),
                policy_version=data.get("policy_version", ""),
                passport_version=data.get("passport_version", ""),
            )

    async def intercept_async(self, tool: str, params: Optional[dict] = None) -> InterceptResult:
        payload = {
            "organisation_id": self.organisation_id,
            "session_id": self.session_id,
            "tool_name": tool,
            "parameters": params or {},
            "passport_id": self.passport_id,
            "token_jwt": self.token_jwt,
        }
        headers = self._sign_headers(payload)
        async with httpx.AsyncClient(**self._client_kwargs) as client:
            resp = await client.post(f"{self.gateway_url}/v1/intercept", json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()["data"]
            return InterceptResult(
                action_id=data.get("action_id", ""),
                verdict=data.get("verdict", "block"),
                risk_score=data.get("risk_score", 0),
                reasoning=data.get("reasoning", ""),
                executed=data.get("executed", False),
                event_id=data.get("event_id", ""),
                capability=data.get("capability", ""),
            )

    def enforce(self, action: Action) -> EnforceResult:
        import asyncio
        return asyncio.run(self.enforce_async(action))

    def intercept(self, tool: str, params: Optional[dict] = None) -> InterceptResult:
        import asyncio
        return asyncio.run(self.intercept_async(tool, params))

    def _sign_headers(self, payload: dict) -> dict[str, str]:
        if not self.signing_secret:
            return {}
        import hashlib
        import hmac
        import json

        body = json.dumps(payload, separators=(",", ":")).encode()
        sig = hmac.new(self.signing_secret.encode(), body, hashlib.sha256).hexdigest()
        return {"X-Remit-Signature": f"sha256={sig}"}
