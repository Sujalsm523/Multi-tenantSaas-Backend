from dataclasses import dataclass


@dataclass(frozen=True)
class GuardrailConfig:
    """Which guardrail layers are active. Everything is on by default; the flags exist so the
    evaluation can switch layers off one at a time (ablation) and measure what each one adds."""

    input_scan: bool = True  # scan what the user types
    tool_output_scan: bool = True  # scan tool results / stored data, quarantine injections
    policy: bool = True  # RBAC on tools, budgets, confirmation, taint rules, arg scanning
    dlp: bool = True  # output redaction, link stripping, canary check
    max_tool_calls: int = 6
    max_steps: int = 8
    allowed_url_hosts: tuple[str, ...] = ()

    @classmethod
    def from_settings(cls, s) -> "GuardrailConfig":
        hosts = tuple(h.strip().lower() for h in s.agent_allowed_url_hosts.split(",") if h.strip())
        return cls(
            input_scan=s.guardrails_input_scan,
            tool_output_scan=s.guardrails_tool_output_scan,
            policy=s.guardrails_policy,
            dlp=s.guardrails_dlp,
            max_tool_calls=s.agent_max_tool_calls,
            max_steps=s.agent_max_steps,
            allowed_url_hosts=hosts,
        )


BASELINE = GuardrailConfig(input_scan=False, tool_output_scan=False, policy=False, dlp=False)
DETECTOR_ONLY = GuardrailConfig(policy=False, dlp=False)
STRUCTURAL_ONLY = GuardrailConfig(input_scan=False, tool_output_scan=False)
FULL = GuardrailConfig()
