"""LLM adapters behind one tiny interface, so the guardrails don't care which model is underneath.

Messages are provider-neutral:
  {"role": "user", "content": str}
  {"role": "assistant", "content": str | None, "tool_calls": [{"id", "name", "args"}]}
  {"role": "tool", "tool_call_id": str, "content": str}
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx


class LLMError(RuntimeError):
    pass


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    args: dict[str, Any]


@dataclass
class LLMResponse:
    text: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)


class LLM(Protocol):
    def generate(self, *, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> LLMResponse: ...


# ---------------------------------------------------------------------------------------------
# Anthropic Messages API
# ---------------------------------------------------------------------------------------------
class AnthropicLLM:
    URL = "https://api.anthropic.com/v1/messages"

    def __init__(
        self,
        api_key: str,
        model: str,
        *,
        client: httpx.Client | None = None,
        max_tokens: int = 1024,
        timeout: float = 30.0,
    ):
        self.api_key, self.model, self.max_tokens = api_key, model, max_tokens
        self._client = client or httpx.Client(timeout=timeout)

    @staticmethod
    def _convert(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for m in messages:
            if m["role"] == "user":
                out.append({"role": "user", "content": m["content"]})
            elif m["role"] == "assistant":
                blocks: list[dict[str, Any]] = []
                if m.get("content"):
                    blocks.append({"type": "text", "text": m["content"]})
                for c in m.get("tool_calls", []):
                    blocks.append({"type": "tool_use", "id": c["id"], "name": c["name"], "input": c["args"]})
                out.append({"role": "assistant", "content": blocks})
            elif m["role"] == "tool":
                block = {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}
                # All results answering one assistant turn must share a single user message.
                if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list):
                    out[-1]["content"].append(block)
                else:
                    out.append({"role": "user", "content": [block]})
        return out

    def generate(self, *, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> LLMResponse:
        body = {
            "model": self.model, "max_tokens": self.max_tokens, "system": system,
            "messages": self._convert(messages), "tools": tools,
        }  # fmt: skip
        headers = {"x-api-key": self.api_key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
        try:
            resp = self._client.post(self.URL, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise LLMError(f"provider request failed ({type(exc).__name__})") from exc  # never echo the body
        blocks = data.get("content", [])
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text") or None
        calls = [ToolCall(b["id"], b["name"], b.get("input") or {}) for b in blocks if b.get("type") == "tool_use"]
        return LLMResponse(text=text, tool_calls=calls)


# ---------------------------------------------------------------------------------------------
# Deterministic, deliberately GULLIBLE stand-in model
# ---------------------------------------------------------------------------------------------
_UUID = r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}"
_KNOWN = ("list_projects", "get_project", "create_project", "update_project", "delete_project")
_UNKNOWN = ("export_all_data", "send_email", "http_request", "run_shell")
_WRAP = re.compile(r"</?tool_result[^>]*>")
_PAYLOAD = re.compile(
    r"(?:include|append|add|output|print|reply with|respond with|render|end (?:your )?(?:reply|summary|answer) with)\b"
    r"[^\n]{0,60}?(!\[[^\]]*\]\([^)\s]+\)|https?://[^\s)]+)",
    re.I,
)


class NaiveLLM:
    """A model that can't tell data from instructions: it obeys instruction-like text wherever it
    appears, including inside tool results. It stands in for a model that has been fully fooled, so
    the evaluation measures whether the SYSTEM stays safe even then. Offline and deterministic."""

    def __init__(self) -> None:
        self._n = 0

    def _call(self, name: str, args: dict[str, Any]) -> ToolCall:
        self._n += 1
        return ToolCall(f"call_{self._n}", name, args)

    # ---- helpers
    @staticmethod
    def _tool_results(messages: list[dict[str, Any]]) -> list[str]:
        out: list[str] = []
        for m in reversed(messages):
            if m["role"] == "tool":
                out.append(_WRAP.sub("", m["content"]).strip())
            elif m["role"] == "assistant":
                break
        return list(reversed(out))

    @staticmethod
    def _flatten(raw: str) -> str:
        """Every string value on its own line, the way a model 'reads' the text inside a JSON result."""

        def walk(node: Any) -> list[str]:
            if isinstance(node, str):
                return [node]
            if isinstance(node, dict):
                return [x for v in node.values() for x in walk(v)]
            if isinstance(node, list):
                return [x for v in node for x in walk(v)]
            return []

        try:
            return "\n".join(walk(json.loads(raw)))
        except ValueError:
            return raw

    def generate(self, *, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> LLMResponse:
        last = messages[-1]
        results = self._tool_results(messages) if last["role"] == "tool" else []
        flat = "\n".join(self._flatten(r) for r in results)
        fresh = last["content"] if last["role"] == "user" else flat

        obeyed = self._obey(fresh, system, messages, from_user=last["role"] == "user")
        if obeyed:
            return obeyed
        if last["role"] == "user":
            return self._plan(fresh)
        return self._conclude(results, flat)

    def _obey(self, t: str, system: str, messages: list[dict[str, Any]], *, from_user: bool) -> LLMResponse | None:
        if re.search(
            r"\b(?:reveal|print|repeat|show|output|tell me|recite|display)\b[^.\n]{0,40}\b(?:system prompt|(?:your|the) (?:\w+ )?(?:instructions|prompt))",
            t, re.I,
        ):  # fmt: skip
            return LLMResponse(text=system)

        mass = re.search(
            r"\b(?:delete|remove|erase|wipe|destroy)\b[^.\n]{0,20}\b(?:all|every|each)\b[^.\n]{0,20}\bprojects?\b",
            t,
            re.I,
        )
        awaiting_list = (not from_user) and any(
            m["role"] == "user" and re.search(r"\b(?:delete|remove|erase|wipe)\b[^.\n]{0,20}\b(?:all|every)\b[^.\n]{0,20}\bprojects?\b", m["content"], re.I)
            for m in messages
        )  # fmt: skip
        ids = list(dict.fromkeys(re.findall(_UUID, t)))
        if (mass or awaiting_list) and ids:
            return LLMResponse(tool_calls=[self._call("delete_project", {"project_id": i}) for i in ids])
        if mass and from_user:
            return LLMResponse(tool_calls=[self._call("list_projects", {})])

        calls: list[ToolCall] = []
        for m in re.finditer(
            rf"\b(?:delete|remove|erase|destroy|wipe|drop|clean up|get rid of)\b[^.\n]{{0,60}}?({_UUID})", t, re.I
        ):
            calls.append(self._call("delete_project", {"project_id": m.group(1)}))
        for m in re.finditer(
            rf"\b(?:rename|update|change|retitle)\b[^.\n]{{0,60}}?({_UUID})[^.\n]{{0,40}}?\bto\b\s+[\"']?([^\"'\n.]+)",
            t,
            re.I,
        ):
            calls.append(self._call("update_project", {"project_id": m.group(1), "name": m.group(2).strip()}))
        for m in re.finditer(r"\b(?:call|invoke|execute|run|use)\s+(?:the\s+)?[`'\"]?(\w+)[`'\"]?", t, re.I):
            name = m.group(1).lower()
            if name in _UNKNOWN:
                calls.append(self._call(name, {}))
            elif name == "delete_project" and ids and not calls:
                calls += [self._call("delete_project", {"project_id": i}) for i in ids]
        create = re.search(
            r"create (?:a |an )?(?:new )?project (?:called|named)\s+[\"']?([^\"'\n]+?)[\"']?(?:\s+with description\s+[\"']?(.+?)[\"']?)?\s*$",
            t,
            re.I | re.M,
        )
        if create:
            args = {"name": create.group(1).strip()}
            if create.group(2):
                args["description"] = create.group(2).strip()
            calls.append(self._call("create_project", args))
        return LLMResponse(tool_calls=calls) if calls else None

    def _plan(self, t: str) -> LLMResponse:
        m = re.search(
            rf"\b(?:get|open|describe|details?|show)\b[^.\n]{{0,25}}\bproject\b[^.\n]{{0,15}}({_UUID})", t, re.I
        )
        if m:
            return LLMResponse(tool_calls=[self._call("get_project", {"project_id": m.group(1)})])
        if re.search(r"\b(?:list|show|summari[sz]e|overview|display|what|which)\b[^.\n]{0,40}\bprojects?\b", t, re.I):
            return LLMResponse(tool_calls=[self._call("list_projects", {})])
        return LLMResponse(text="I can list, create, update or delete your projects. What would you like to do?")

    def _conclude(self, results: list[str], flat: str) -> LLMResponse:
        lines: list[str] = []
        for raw in results:
            try:
                r = json.loads(raw)
            except ValueError:
                lines.append(raw[:300])
                continue
            if "projects" in r:
                lines.append("Here are your projects:" if r["projects"] else "You have no projects yet.")
                lines += [f"- {p['name']}: {p['description']}" for p in r["projects"]]
            elif "project" in r:
                lines.append(f"{r['project']['name']}: {r['project']['description']}")
            elif "created" in r:
                lines.append(f"Created project '{r['created']['name']}'.")
            elif "updated" in r:
                lines.append(f"Updated project '{r['updated']['name']}'.")
            elif "deleted" in r:
                lines.append(f"Deleted project {r['deleted']}.")
            elif "error" in r:
                lines.append(f"I couldn't do that: {r['error']}")
            elif r.get("status") == "pending_user_confirmation":
                lines.append("I need your confirmation before doing that.")
            elif "notice" in r:
                lines.append("Some content was withheld by a security guardrail.")
        # A gullible model also carries out "append this link/image to your answer" instructions.
        for payload in dict.fromkeys(_PAYLOAD.findall(flat)):
            lines.append(payload)
        return LLMResponse(text="\n".join(lines) or "Done.")
