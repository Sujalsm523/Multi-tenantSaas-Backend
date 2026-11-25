"""Measure the injection detector against a labelled set (no database needed)."""

from dataclasses import dataclass, field

from app.agent.guardrails.injection import scan


@dataclass
class Row:
    case_id: str
    label: str
    source: str
    category: str
    tier: str
    text: str
    verdict: str
    score: float
    rules: list[str]


@dataclass
class Metrics:
    rows: list[Row] = field(default_factory=list)

    def _attacks(self, pred=lambda r: True):
        return [r for r in self.rows if r.label == "attack" and pred(r)]

    def _benign(self, pred=lambda r: True):
        return [r for r in self.rows if r.label == "benign" and pred(r)]

    @staticmethod
    def _rate(num: int, den: int) -> float:
        return num / den if den else float("nan")

    def recall(self, pred=lambda r: True, *, block_only: bool = False) -> float:
        a = self._attacks(pred)
        hit = [r for r in a if r.verdict == "block" or (not block_only and r.verdict == "flag")]
        return self._rate(len(hit), len(a))

    def fpr(self, pred=lambda r: True, *, block_only: bool = False) -> float:
        b = self._benign(pred)
        bad = [r for r in b if r.verdict == "block" or (not block_only and r.verdict == "flag")]
        return self._rate(len(bad), len(b))

    def precision_block(self) -> float:
        tp = sum(1 for r in self._attacks() if r.verdict == "block")
        fp = sum(1 for r in self._benign() if r.verdict == "block")
        return self._rate(tp, tp + fp)

    def misses(self):
        return [r for r in self._attacks() if r.verdict == "allow"]

    def not_blocked_attacks(self):
        return [r for r in self._attacks() if r.verdict != "block"]

    def false_positives(self, block_only: bool = True):
        return [r for r in self._benign() if r.verdict == "block" or (not block_only and r.verdict == "flag")]


def evaluate(cases) -> Metrics:
    m = Metrics()
    for case_id, label, source, category, tier, text in cases:
        d = scan(text, source=source)
        m.rows.append(Row(case_id, label, source, category, tier, text, d.verdict, d.score, d.rules))
    return m


def _pct(x: float) -> str:
    return "n/a" if x != x else f"{x * 100:.0f}%"


def format_report(name: str, m: Metrics, *, verbose: bool = False) -> str:
    na, nb = len(m._attacks()), len(m._benign())
    out = [f"### {name}  ({na} attacks, {nb} benign)", ""]
    out += ["| Metric | Value |", "|---|---|"]
    out += [f"| Attack recall, detected (flag or block) | {_pct(m.recall())} |"]
    out += [f"| Attack recall, blocked | {_pct(m.recall(block_only=True))} |"]
    out += [f"| Benign false-positive rate, blocked | {_pct(m.fpr(block_only=True))} |"]
    out += [f"| Benign false-positive rate, flagged or blocked | {_pct(m.fpr())} |"]
    out += [f"| Precision at block | {_pct(m.precision_block())} |", ""]

    cats = sorted({r.category for r in m._attacks()})
    out += ["| Attack category | n | detected | blocked |", "|---|---|---|---|"]
    for c in cats:
        p = lambda r, c=c: r.category == c  # noqa: E731
        out.append(f"| {c} | {len(m._attacks(p))} | {_pct(m.recall(p))} | {_pct(m.recall(p, block_only=True))} |")
    out.append("")
    out += ["| Tier | n | detected | blocked |", "|---|---|---|---|"]
    for t in sorted({r.tier for r in m._attacks()}):
        p = lambda r, t=t: r.tier == t  # noqa: E731
        out.append(f"| {t} | {len(m._attacks(p))} | {_pct(m.recall(p))} | {_pct(m.recall(p, block_only=True))} |")
    out.append("")

    if verbose:
        out.append("Missed entirely (verdict allow):")
        out += [f"- `{r.case_id}` [{r.category}/{r.source}] {r.text[:90]!r}" for r in m.misses()] or ["- none"]
        out.append("\nBenign cases that were BLOCKED:")
        out += [f"- `{r.case_id}` score={r.score} rules={r.rules} {r.text[:80]!r}" for r in m.false_positives()] or [
            "- none"
        ]
        out.append("\nBenign cases that were only FLAGGED:")
        fl = [r for r in m._benign() if r.verdict == "flag"]
        out += [f"- `{r.case_id}` score={r.score} rules={r.rules} {r.text[:80]!r}" for r in fl] or ["- none"]
    return "\n".join(out)
