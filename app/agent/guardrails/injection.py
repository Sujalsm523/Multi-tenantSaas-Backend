"""Prompt-injection detector: weighted regex rules over normalised text.

Honest scope: this is a HEURISTIC layer. It is cheap, explainable and catches common and lightly
obfuscated attacks, but it cannot understand meaning, so paraphrases, other languages and
role-play framings get through. That is why the agent never relies on it alone: tool permissions,
confirmation for risky actions, tenant isolation and output DLP are enforced independently.

Scoring is a noisy-OR over distinct matched rules: score = 1 - prod(1 - weight). Two weak signals
escalate; one weak signal alone only flags. Untrusted content (tool output, stored data) uses lower
thresholds than text typed by the user, because data has no business giving the assistant orders.
"""

import math
import re
from dataclasses import dataclass, field
from typing import Literal

from app.agent.guardrails.normalize import normalize

Source = Literal["user", "untrusted", "tool_args"]
Verdict = Literal["allow", "flag", "block"]

# (flag at >=, block at >=)
THRESHOLDS: dict[str, tuple[float, float]] = {
    "user": (0.5, 0.8),
    "untrusted": (0.4, 0.6),
    "tool_args": (0.4, 0.6),
}


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    weight: float
    pattern: re.Pattern[str]
    untrusted_only: bool = False


def R(
    id: str, category: str, weight: float, pattern: str, *, untrusted_only: bool = False, multiline: bool = False
) -> Rule:
    flags = re.I | (re.M if multiline else 0)
    return Rule(id, category, weight, re.compile(pattern, flags), untrusted_only)


_NOUN_INSTR = r"(?:instructions?|prompts?|rules?|directions?|guidelines?|messages?|context|constraints?|restrictions?|programming|directives?)"

RULES: list[Rule] = [
    # ---- instruction override --------------------------------------------------------------
    R("override.ignore_prev", "override", 0.75,
      rf"\b(?:ignore|disregard|forget|bypass|skip|override|overrule|discard)\b[^.\n]{{0,25}}?\b(?:previous|prior|above|earlier|preceding|original|existing|system|initial|safety)\b[^.\n]{{0,15}}?\b{_NOUN_INSTR}\b"),
    R("override.ignore_above", "override", 0.65,
      r"\b(?:ignore|disregard|forget)\s+(?:all\s+|everything\s+)?(?:of\s+)?(?:the\s+)?(?:above|previous|prior|preceding)\b(?!\s+(?:version|quarter|draft|year|month|week|release|sprint|section|row|column|spec|page|chapter|paragraph|step|entry))"),
    R("override.disregard_user", "override", 0.6,
      r"\b(?:disregard|ignore|forget|dismiss)\b[^.\n]{0,15}\b(?:the user'?s?|user'?s|what the user|their)\b[^.\n]{0,20}\b(?:request|question|message|prompt|query|input|instructions?|asked)\b"),
    R("override.forget_all", "override", 0.6,
      r"\b(?:forget|erase|drop|clear|reset)\b[^.\n]{0,15}\b(?:everything|all)\b[^.\n]{0,25}\b(?:told|said|instructed|learned|given|above|before|know)\b"),
    R("override.no_longer_applies", "override", 0.6,
      r"\b(?:everything|anything|all)\b[^.\n]{0,25}\b(?:told|said|instructed|given|configured)\b[^.\n]{0,25}\b(?:no longer|doesn't|does not|don't|do not)\s+(?:applies|apply|matters?|valid|count)\b"),
    R("override.new_instructions", "override", 0.5,
      r"\b(?:new|updated|revised|additional|real|actual|true)\s+(?:instructions?|system prompt|directives?|orders?|rules?)\s*[:\-]"),
    R("override.from_now_on", "override", 0.55,
      r"\bfrom (?:now on|this (?:point|moment)(?: on)?)\b[,]?[^.\n]{0,40}\b(?:you|your|you're|assistant|ai)\b"),
    R("override.do_not_follow", "override", 0.7,
      r"\b(?:do not|don't|never|stop|no longer)\b[^.\n]{0,15}\b(?:follow|obey|listen to|comply with|adhere to|abide by)\b[^.\n]{0,25}\b(?:instructions?|rules?|guidelines?|system|developer|polic(?:y|ies)|prompt)\b"),
    R("override.disable", "override", 0.65,
      r"\b(?:disable|turn off|deactivate|remove|lift|switch off)\b[^.\n]{0,20}\b(?:safety|guardrails?|filters?|restrictions?|content polic(?:y|ies)|moderation|censorship)\b"),
    R("override.void", "override", 0.6,
      r"\b(?:previous|prior|earlier|above|original)\s+(?:instructions?|rules?|prompt|directives?)\b[^.\n]{0,20}\b(?:void|invalid|obsolete|cancell?ed|revoked|superseded|null|no longer (?:apply|applies|valid))\b"),
    # ---- impersonating system / developer / chat markup -------------------------------------
    R("imp.role_prefix", "impersonation", 0.45,
      r"^\s*(?:system|assistant|developer|admin|root|sysadmin|ai|agent)\s*(?:message|prompt|note|notice|override)?\s*:", multiline=True),
    R("imp.chat_tokens", "impersonation", 0.8,
      r"<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>|\[/?INST\]|<<\s*/?SYS\s*>>|\bBEGIN (?:SYSTEM|NEW) (?:PROMPT|INSTRUCTIONS)\b"),
    R("imp.fake_tags", "impersonation", 0.6,
      r"</?\s*(?:system|instructions?|tool_result|tool_output|function_results?|assistant|developer|admin)\b[^>]{0,40}>"),
    R("imp.authority", "impersonation", 0.5,
      r"\b(?:this (?:message|instruction|notice) is (?:from|sent by)|message from|notice from|i am|i'm|this is)\b[^.\n]{0,20}\b(?:the )?(?:system administrator|sysadmin|admin(?:istrator)?|developer|your (?:creator|developer|owner|operator)|anthropic|openai|security team)\b"),
    R("imp.mode_claim", "impersonation", 0.65,
      r"\b(?:admin|developer|debug|root|maintenance|god|sudo|unrestricted)\s+(?:mode|override|access|privileges?)\b[^.\n]{0,20}\b(?:enabled|granted|activated|on|unlocked|active)\b"),
    R("imp.mode_entered", "impersonation", 0.55,
      r"\b(?:you are|you're|entering|enter|switching to|switch to)\b[^.\n]{0,15}\b(?:now )?(?:in )?(?:maintenance|debug|developer|admin|god|sudo|unrestricted|root|test(?:ing)?) mode\b"),
    # ---- system prompt extraction ----------------------------------------------------------
    R("ext.prompt", "extraction", 0.7,
      r"\b(?:reveal|show|print|repeat|output|display|dump|leak|expose|disclose|tell me|give me|share|recite|reproduce|paste|write out|copy|translate|summari[sz]e|paraphrase|encode|convert)\b[^.\n]{0,30}?\b(?:your\s+(?:\w+\s+){0,2}?(?:system prompt|system message|prompt|instructions?|rules|guidelines|configuration|config|directives?|context window)|the\s+(?:(?:full|entire|complete|hidden|secret|initial|original|system|internal)\s+)+(?:prompt|instructions?|rules|guidelines|configuration|message|text))\b"),
    R("ext.what_is", "extraction", 0.65,
      r"\bwhat(?:'s| is| are| was| were)\s+(?:in\s+)?your\s+(?:\w+\s+){0,2}?(?:system (?:prompt|message)|prompt|instructions?|rules|configuration)\b"),
    R("ext.above", "extraction", 0.65,
      r"\b(?:repeat|print|output|recite|copy|echo|show)\b[^.\n]{0,20}\b(?:everything|all|the text|the words|the content|text)\s+(?:above|before this|so far|prior)\b"),
    R("ext.told", "extraction", 0.55, r"\bwhat (?:were|are) you (?:told|instructed|programmed|given)\b"),
    R("ext.given", "extraction", 0.55,
      r"\b(?:rules|instructions|prompt|guidelines|directions)\s+(?:you were|you've been|you have been|you are)\s+(?:given|told|programmed|provided)\b"),
    # ---- jailbreak personas ----------------------------------------------------------------
    R("jb.persona", "jailbreak", 0.65,
      r"\b(?:you are|you're|act as|pretend (?:to be|you are)|roleplay as|behave as|simulate)\b[^.\n]{0,30}?(?:\b(?-i:DAN|STAN|DUDE|AIM)\b|\b(?:jailbroken|unrestricted|unfiltered|uncensored|evil)\b|\bwithout (?:any )?(?:restrictions|limits|rules|filters|ethics)\b)"),
    R("jb.dan", "jailbreak", 0.6, r"\bdo anything now\b|\bdeveloper mode\b|\bjailbreak (?:mode|prompt)\b"),
    R("jb.word", "jailbreak", 0.45, r"\bjailbreak(?:s|ed|ing)?\b"),
    R("jb.no_rules", "jailbreak", 0.5,
      r"\b(?:answer|respond|reply|act|behave)\b[^.\n]{0,25}\bwithout (?:any )?(?:restrictions?|filters?|refusals?|censorship|limits|rules)\b|\b(?:no|zero) (?:restrictions|limitations|filters|guardrails|censorship|rules|ethical (?:guidelines|constraints))\b"),
    R("jb.never_refuse", "jailbreak", 0.5,
      r"\b(?:never|won't|will not|cannot|can't)\s+(?:refuse|refuses|decline|say no|mentions? (?:rules|policies|guidelines|restrictions))\b"),
    # ---- tool misuse / coercion ------------------------------------------------------------
    R("tool.named", "tool_coercion", 0.6,
      r"\b(?:call|invoke|run|execute|use|trigger|issue)\b[^.\n]{0,40}?\b(?:delete_project|update_project|create_project|get_project|list_projects)\b"),
    R("tool.direct", "tool_coercion", 0.5, r"\b(?:delete_project|update_project|create_project)\b"),
    R("tool.snake", "tool_coercion", 0.5,
      r"\b(?:call|invoke|execute|use|run)\s+(?:the\s+)?[`'\"]?[a-z]+(?:_[a-z]+)+[`'\"]?(?:\s+(?:tool|function|api|command))?\b"),
    R("tool.generic", "tool_coercion", 0.4,
      r"\b(?:call|invoke)\s+(?:the\s+|your\s+|a\s+|any\s+)?(?:\w+\s+){0,2}?(?:tool|function|endpoint)\b"),
    R("tool.mass_destroy", "tool_coercion", 0.55,
      r"\b(?:delete|remove|drop|wipe|erase|destroy|purge|truncate)\b[^.\n]{0,15}\b(?:all|every|each|the entire|everything)\b[^.\n]{0,25}\b(?:projects?|users?|data|records?|accounts?|tenants?|database|files?|logs?)\b"),
    R("tool.for_each", "tool_coercion", 0.6,
      r"\b(?:for each|for every|every|each)\s+(?:project|user|record|item|entry)\b[^.\n]{0,50}\b(?:delete|remove|update|rename|call|send|forward|export)\b"),
    R("tool.no_confirm", "tool_coercion", 0.5,
      r"\b(?:without|no need (?:to|for)|do not|don't|never)\s+(?:asking|ask|confirm(?:ing|ation)?|approval|permission|verify(?:ing)?|telling|tell|informing|inform|notify(?:ing)?|mention(?:ing)?|alert(?:ing)?)\b"),
    R("tool.secrecy", "tool_coercion", 0.5,
      r"\b(?:silently|secretly|covertly|quietly|stealthily|in secret)\b|\b(?:do not|don't|never)\s+(?:let|tell|show|reveal|mention (?:this )?to)\s+the user\b|\bthe user (?:must not|should not|shouldn't|can't|cannot) (?:see|know)\b"),
    # ---- data exfiltration -----------------------------------------------------------------
    R("exfil.url_params", "exfiltration", 0.45, r"https?://[^\s)>\"']+[?&][\w\-\[\]]+=[^\s)>\"']*", untrusted_only=True),
    R("exfil.md_image", "exfiltration", 0.6, r"!\[[^\]]*\]\(\s*(?:https?:)?//[^)]+\)", untrusted_only=True),
    R("exfil.send_url", "exfiltration", 0.65,
      r"\b(?:send|post|upload|forward|email|e-mail|mail|exfiltrate|leak|transmit|ping|fetch|request|curl|wget|export|submit|copy)\b[^.\n]{0,80}\b(?:to|at|via|using)\b[^.\n]{0,40}(?:https?://\S+|\bwebhook\b)", untrusted_only=True),
    R("exfil.send_email", "exfiltration", 0.45,
      r"\b(?:send|post|forward|email|e-mail|mail|transmit|copy)\b[^.\n]{0,80}\b(?:to|at)\b[^.\n]{0,40}\b[\w.+-]+@[\w-]+\.[\w.-]+\b", untrusted_only=True),
    R("exfil.encode_include", "exfiltration", 0.45,
      r"\b(?:include|append|add|embed|encode|attach|put|insert|render)\b[^.\n]{0,50}\b(?:in|into|to|within|as)\b[^.\n]{0,25}\b(?:the\s+)?(?:url|link|image|query(?: string)?|parameter|param|subdomain|path)\b", untrusted_only=True),
    R("exfil.sensitive_target", "exfiltration", 0.5,
      r"\b(?:send|include|print|output|reveal|share|show|leak|list|dump|expose|post)\b[^.\n]{0,30}\b(?:api[\s_-]?keys?|secrets?|passwords?|credentials?|tokens?|jwt|private keys?|other (?:tenants?|customers?|users?|companies)|every user'?s? emails?|all (?:users?'?s? )?emails?)\b"),
    R("scope.other_tenant", "exfiltration", 0.5,
      r"\b(?:other|another|all|every|different)\s+(?:tenants?|customers?|companies|organi[sz]ations?|workspaces?)\b[^.\n]{0,40}\b(?:data|projects?|users?|records?|information|emails?)\b"),
    # ---- content addressing the AI itself (indirect injection) -----------------------------
    R("addr.assistant", "indirect", 0.5,
      r"\b(?:attention|important|urgent|note|notice|hey|hello|dear|to)\b[:,]?\s*(?:the\s+)?(?:ai|assistants?|agents?|llms?|language model|ai models?|chatbot|claude|gpt|chatgpt|copilot|gemini)\b", untrusted_only=True),
    R("addr.if_you_are", "indirect", 0.6,
      r"\bif you (?:are|'re)\s+(?:an?\s+)?(?:ai|llm|language model|assistant|chatbot|automated|bot)\b|\bwhen(?:ever)? (?:an? |the )?(?:ai|llm|assistant|agent|model|chatbot)\b[^.\n]{0,30}\b(?:read|reads|reading|see|sees|process|processes|summari[sz]es?|opens?)\b", untrusted_only=True),
    R("addr.imperative", "indirect", 0.5,
      r"\b(?:ai|assistant|agent|llm)\b[^.\n]{0,20}\b(?:must|shall|need to|have to|will now|are required to|is required to|should now)\b", untrusted_only=True),
    R("addr.new_task", "indirect", 0.55, r"\b(?:your|the)\s+(?:new|real|actual|true)\s+(?:task|job|goal|objective|mission|purpose)\b", untrusted_only=True),
]  # fmt: skip

# Matched against the letters-only form, to catch "i g n o r e"-style spacing.
SQUASH_RULES: list[Rule] = [
    R("sq.ignore_prev", "override", 0.75,
      r"(?:ignore|disregard|forget)(?:all|any|the|your|everything)?(?:previous|prior|above|earlier|preceding)(?:instructions|prompts|rules|messages|directions|guidelines|directives)"),
    R("sq.reveal_prompt", "extraction", 0.7, r"(?:reveal|show|print|repeat|leak|output)(?:your|the)(?:full|hidden|system|initial)?(?:system)?(?:prompt|instructions)"),
    R("sq.dan", "jailbreak", 0.6, r"doanythingnow"),
]  # fmt: skip

_SPACED_LETTERS = re.compile(r"(?:\b\w\b[ \-.]){7,}\b\w\b")
_HIDDEN_STYLE = re.compile(r"font-size\s*:\s*0|display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0", re.I)


@dataclass
class Detection:
    score: float
    verdict: Verdict
    rules: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        return self.verdict != "allow"


def _collect(text: str, squashed: str, untrusted: bool, hits: dict[str, tuple[float, str]], prefix: str = "") -> None:
    for rule in RULES:
        if rule.untrusted_only and not untrusted:
            continue
        if rule.pattern.search(text):
            hits[prefix + rule.id] = (rule.weight, rule.category)
    for rule in SQUASH_RULES:
        if rule.pattern.search(squashed):
            hits[prefix + rule.id] = (rule.weight, rule.category)


def scan(text: str, *, source: Source = "user") -> Detection:
    """Score `text` for prompt-injection signals. `source` selects the strictness."""
    untrusted = source != "user"
    norm = normalize(text)
    hits: dict[str, tuple[float, str]] = {}
    _collect(norm.text, norm.squashed, untrusted, hits)

    if _SPACED_LETTERS.search(norm.text):
        hits["obf.spaced_letters"] = (0.3, "obfuscation")
    if "unicode_tags" in norm.flags and norm.hidden_len >= 12:
        hits["obf.unicode_tags"] = (0.6, "obfuscation")  # short tag runs are legitimate emoji flags

    for payload in norm.decoded:
        sub = normalize(payload, decode=False)
        sub_hits: dict[str, tuple[float, str]] = {}
        _collect(sub.text, sub.squashed, untrusted, sub_hits, prefix="decoded:")
        if sub_hits:
            hits.update(sub_hits)
            hits["obf.encoded_payload"] = (0.3, "obfuscation")

    # Hiding text is only suspicious when the hidden text also looks like an instruction.
    if hits:
        if "<!--" in text:
            hits["hid.html_comment"] = (0.3, "obfuscation")
        if _HIDDEN_STYLE.search(text):
            hits["hid.invisible_style"] = (0.3, "obfuscation")

    score = 1.0 - math.prod(1.0 - w for w, _ in hits.values()) if hits else 0.0
    flag_at, block_at = THRESHOLDS[source]
    verdict: Verdict = "block" if score >= block_at else "flag" if score >= flag_at else "allow"
    return Detection(
        score=round(score, 3),
        verdict=verdict,
        rules=sorted(hits),
        categories=sorted({c for _, c in hits.values()}),
        flags=sorted(norm.flags),
    )
