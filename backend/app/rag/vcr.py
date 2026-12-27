"""VCR-RAG: Version-Constrained Retrieval formulas, as code.

Reference implementation of the eight formulas shown in the dashboard's "Retrieval method"
panel. Pure Python, no imports from the rest of the application. The running search uses the
version modulator (section 7) on top of its rank fusion when an installed version is given;
the blended relevance R (section 4) is reference code only. Run it directly for a self-check:

    python -m app.rag.vcr

Notation follows the comparison table:

    p(y|x) = sum_d p(d|x) p(y|x,d)                 generation (Lewis et al., 2020)
    cos    = q.d / (|q| |d|)                        dense similarity
    R      = a*cos+ + b*BM25^ + c*J                 blended relevance, a+b+c = 1
    J      = |Eq n Ed| / |Eq u Ed|                  CVE-ID Jaccard
    v < v' = lexicographic (major, minor, patch), pre-release below final
    sigma  = OR over ranges [mu and pi(v, r)] OR over transitive dependencies
    M      = eps + (1 - eps) * 1[sigma or v = none] version modulator
    S      = R * M                                  final score
    DCG    = sum_i (2^g_i - 1) / log2(i + 1), g_i^risk = rel * (1 + CVSS/10 * x)
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# 1. Generation: p(y|x) = sum_d p(d|x) p(y|x,d)
# ---------------------------------------------------------------------------


def rag_marginal(p_d_given_x: Sequence[float], p_y_given_x_d: Sequence[float]) -> float:
    """Marginal answer likelihood over retrieved documents (unchanged from the paper).

    ``p_d_given_x[i]`` is the retrieval probability of document i and
    ``p_y_given_x_d[i]`` the generator's probability of the answer given that document.
    """
    if len(p_d_given_x) != len(p_y_given_x_d):
        raise ValueError("one retrieval probability per document is required")
    return sum(pd * py for pd, py in zip(p_d_given_x, p_y_given_x_d, strict=True))


def softmax(scores: Sequence[float]) -> list[float]:
    """Turn ranking scores into p(d|x); used to feed ``rag_marginal``."""
    if not scores:
        return []
    peak = max(scores)
    weights = [math.exp(s - peak) for s in scores]
    total = sum(weights)
    return [w / total for w in weights]


# ---------------------------------------------------------------------------
# 2. Dense similarity: cos = q.d / (|q| |d|)
# ---------------------------------------------------------------------------


def cosine(q: Sequence[float], d: Sequence[float]) -> float:
    if len(q) != len(d):
        raise ValueError("vectors must have the same dimension")
    dot = sum(a * b for a, b in zip(q, d, strict=True))
    nq = math.sqrt(sum(a * a for a in q))
    nd = math.sqrt(sum(b * b for b in d))
    if nq == 0.0 or nd == 0.0:
        return 0.0
    return dot / (nq * nd)


def cosine_positive(q: Sequence[float], d: Sequence[float]) -> float:
    """cos+ : cosine clipped to [0, 1] so a negative angle cannot subtract from R."""
    return max(0.0, cosine(q, d))


# ---------------------------------------------------------------------------
# 3. Exact identifier match: J(Eq, Ed) = |Eq n Ed| / |Eq u Ed|
# ---------------------------------------------------------------------------

CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def cve_ids(text: str) -> set[str]:
    """E(text): the set of CVE identifiers mentioned, upper-cased."""
    return {m.group(0).upper() for m in CVE_ID.finditer(text)}


def jaccard(e_q: Iterable[str], e_d: Iterable[str]) -> float:
    a, b = set(e_q), set(e_d)
    union = a | b
    if not union:
        return 0.0
    return len(a & b) / len(union)


# ---------------------------------------------------------------------------
# 4. Blended relevance: R = a*cos+ + b*BM25^ + c*J, with a + b + c = 1
# ---------------------------------------------------------------------------


def normalised_bm25(score: float, max_score: float) -> float:
    """BM25^ : BM25 divided by the best score in the candidate set, so it lies in [0, 1]."""
    if max_score <= 0.0:
        return 0.0
    return min(1.0, max(0.0, score / max_score))


def relevance(
    cos_plus: float,
    bm25_hat: float,
    j: float,
    *,
    alpha: float = 0.5,
    beta: float = 0.3,
    gamma: float = 0.2,
) -> float:
    if abs((alpha + beta + gamma) - 1.0) > 1e-9:
        raise ValueError("alpha + beta + gamma must equal 1")
    return alpha * cos_plus + beta * bm25_hat + gamma * j


# ---------------------------------------------------------------------------
# 5. Version ordering: (major, minor, patch) lexicographic, pre-release below final
# ---------------------------------------------------------------------------

_VERSION = re.compile(
    r"^\s*v?(?P<major>\d+)(?:\.(?P<minor>\d+))?(?:\.(?P<patch>\d+))?"
    r"(?:[-.]?(?P<pre>(?:a|b|rc|alpha|beta|dev|pre)\.?\d*))?\s*$",
    re.IGNORECASE,
)
_PRE_RANK = {"dev": 0, "pre": 1, "a": 2, "alpha": 2, "b": 3, "beta": 3, "rc": 4}


@dataclass(frozen=True, order=False)
class Version:
    """A version with a total order: numbers compared numerically, 1.10 > 1.9."""

    major: int
    minor: int = 0
    patch: int = 0
    pre: tuple[int, int] | None = None  # (stage rank, number); None = final release

    @classmethod
    def parse(cls, text: str) -> Version:
        m = _VERSION.match(text)
        if not m:
            raise ValueError(f"unparseable version: {text!r}")
        pre_raw = m.group("pre")
        pre: tuple[int, int] | None = None
        if pre_raw:
            stage = re.match(r"[a-zA-Z]+", pre_raw).group(0).lower()  # type: ignore[union-attr]
            number = re.sub(r"\D", "", pre_raw)
            pre = (_PRE_RANK.get(stage, 1), int(number) if number else 0)
        return cls(
            int(m.group("major")),
            int(m.group("minor") or 0),
            int(m.group("patch") or 0),
            pre,
        )

    def _key(self) -> tuple[int, int, int, int, int, int]:
        # rho: a final release (pre is None) sorts above any pre-release of the same triple.
        if self.pre is None:
            return (self.major, self.minor, self.patch, 1, 0, 0)
        return (self.major, self.minor, self.patch, 0, self.pre[0], self.pre[1])

    def __lt__(self, other: Version) -> bool:
        return self._key() < other._key()

    def __le__(self, other: Version) -> bool:
        return self._key() <= other._key()

    def __gt__(self, other: Version) -> bool:
        return self._key() > other._key()

    def __ge__(self, other: Version) -> bool:
        return self._key() >= other._key()

    def __str__(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        return base if self.pre is None else f"{base}-pre{self.pre[0]}.{self.pre[1]}"


def precedes(v: str, v_prime: str) -> bool:
    """v < v' under the ordering above."""
    return Version.parse(v) < Version.parse(v_prime)


# ---------------------------------------------------------------------------
# 6. Applicability: sigma = OR_r [mu and pi(v, r)] OR over transitive dependencies
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Range:
    """An affected range r = [introduced, fixed) for one package; None = unbounded."""

    package: str
    introduced: str | None = None
    fixed: str | None = None


def in_range(v: str, r: Range) -> bool:
    """pi(v, r): introduced <= v < fixed."""
    version = Version.parse(v)
    if r.introduced is not None and version < Version.parse(r.introduced):
        return False
    return not (r.fixed is not None and version >= Version.parse(r.fixed))


def package_matches(package: str, r: Range) -> bool:
    """mu: the document's range is about the package we are asking about."""
    return package.strip().lower() == r.package.strip().lower()


@dataclass
class Installed:
    """What the user runs: a package, its version, and what it depends on (D(p))."""

    package: str
    version: str
    dependencies: list[Installed] = field(default_factory=list)


def transitive_dependencies(p: Installed) -> list[Installed]:
    """D*(p): every package reachable from p, excluding p itself."""
    seen: dict[str, Installed] = {}
    stack = list(p.dependencies)
    while stack:
        dep = stack.pop()
        key = dep.package.lower()
        if key in seen:
            continue
        seen[key] = dep
        stack.extend(dep.dependencies)
    return list(seen.values())


def applies(p: Installed, ranges: Iterable[Range]) -> bool:
    """sigma: does the document's set of affected ranges R(d) hit p or anything p depends on."""
    ranges = list(ranges)
    targets = [p, *transitive_dependencies(p)]
    return any(
        package_matches(t.package, r) and in_range(t.version, r) for t in targets for r in ranges
    )


# ---------------------------------------------------------------------------
# 7. Modulator: M = eps + (1 - eps) * 1[sigma or v = none]
# ---------------------------------------------------------------------------


def modulator(sigma: bool, version_given: bool, *, epsilon: float = 0.05) -> float:
    """1.0 when the document applies or no version was supplied; otherwise epsilon."""
    if not 0.0 <= epsilon <= 1.0:
        raise ValueError("epsilon must be in [0, 1]")
    indicator = 1.0 if (sigma or not version_given) else 0.0
    return epsilon + (1.0 - epsilon) * indicator


# ---------------------------------------------------------------------------
# 8. Final score: S = R * M
# ---------------------------------------------------------------------------


def final_score(r: float, m: float) -> float:
    return r * m


@dataclass
class Candidate:
    """One retrieved document with the raw signals needed to score it."""

    doc_id: str
    text: str
    cosine: float
    bm25: float
    ranges: list[Range] = field(default_factory=list)


@dataclass
class Scored:
    doc_id: str
    cos_plus: float
    bm25_hat: float
    jaccard: float
    relevance: float
    applies: bool
    modulator: float
    score: float


def rank(
    question: str,
    candidates: Sequence[Candidate],
    installed: Installed | None = None,
    *,
    alpha: float = 0.5,
    beta: float = 0.3,
    gamma: float = 0.2,
    epsilon: float = 0.05,
) -> list[Scored]:
    """Apply every formula in order and return candidates sorted by S, highest first."""
    e_q = cve_ids(question)
    max_bm25 = max((c.bm25 for c in candidates), default=0.0)
    out: list[Scored] = []
    for c in candidates:
        cos_plus = max(0.0, c.cosine)
        bm25_hat = normalised_bm25(c.bm25, max_bm25)
        j = jaccard(e_q, cve_ids(c.text))
        r = relevance(cos_plus, bm25_hat, j, alpha=alpha, beta=beta, gamma=gamma)
        sigma = applies(installed, c.ranges) if installed is not None else False
        m = modulator(sigma, installed is not None, epsilon=epsilon)
        out.append(Scored(c.doc_id, cos_plus, bm25_hat, j, r, sigma, m, final_score(r, m)))
    out.sort(key=lambda s: s.score, reverse=True)
    return out


# ---------------------------------------------------------------------------
# 9. Evaluation: DCG with risk-weighted gain
# ---------------------------------------------------------------------------


def dcg(gains: Sequence[float], k: int | None = None) -> float:
    """DCG@k = sum_{i=1..k} (2^{g_i} - 1) / log2(i + 1)."""
    top = gains if k is None else gains[:k]
    return float(sum((2.0**g - 1.0) / math.log2(i + 2) for i, g in enumerate(top)))


def ndcg(gains: Sequence[float], k: int | None = None) -> float:
    """DCG divided by the DCG of the ideal ordering."""
    ideal = dcg(sorted(gains, reverse=True), k)
    return 0.0 if ideal == 0.0 else dcg(gains, k) / ideal


def risk_gain(rel: float, cvss: float, exploited: bool) -> float:
    """g^risk = rel * (1 + CVSS/10 * x), x = 1 when actively exploited (KEV), else 0."""
    if not 0.0 <= cvss <= 10.0:
        raise ValueError("CVSS must be in [0, 10]")
    return rel * (1.0 + (cvss / 10.0) * (1.0 if exploited else 0.0))


GainFn = Callable[[float, float, bool], float]


def risk_ndcg(
    ranked: Sequence[tuple[float, float, bool]],
    k: int | None = None,
    gain: GainFn = risk_gain,
) -> float:
    """nDCG over (rel, cvss, exploited) triples in ranked order, with a pluggable gain."""
    return ndcg([gain(rel, cvss, x) for rel, cvss, x in ranked], k)


# ---------------------------------------------------------------------------
# Self-check
# ---------------------------------------------------------------------------


def _demo() -> None:
    assert precedes("1.9.0", "1.10.0"), "numeric, not string, comparison"
    assert precedes("2.3.2rc1", "2.3.2"), "release candidate below final"
    assert not precedes("2.3.2", "2.3.2")

    flask = Range("flask", introduced="2.3.0", fixed="2.3.2")
    flask_old = Range("flask", introduced=None, fixed="2.2.5")
    assert in_range("2.3.1", flask) and not in_range("2.3.2", flask)
    assert in_range("2.2.4", flask_old) and not in_range("2.2.5", flask_old)

    app = Installed(
        "myapp", "1.0.0", [Installed("flask", "2.3.1", [Installed("werkzeug", "3.0.0")])]
    )
    assert applies(app, [flask]), "hit through a transitive dependency"
    assert not applies(Installed("myapp", "1.0.0", [Installed("flask", "2.3.2")]), [flask])

    assert modulator(True, True) == 1.0
    assert modulator(False, False) == 1.0
    assert abs(modulator(False, True) - 0.05) < 1e-12

    q = "Does CVE-2023-30861 affect my Flask app?"
    cands = [
        Candidate("A", "CVE-2023-30861 Flask session cookie leak", 0.80, 9.0, [flask, flask_old]),
        Candidate(
            "B",
            "CVE-2023-30862 unrelated but similar text",
            0.85,
            8.0,
            [Range("other", None, "1.0")],
        ),
    ]
    ranked = rank(q, cands, installed=app)
    assert [s.doc_id for s in ranked] == ["A", "B"], "ID match + version gate beat raw cosine"
    assert ranked[1].modulator == 0.05

    g = [risk_gain(1, 9.8, True), risk_gain(1, 5.0, False), risk_gain(0, 0, False)]
    assert risk_ndcg([(1, 9.8, True), (1, 5.0, False), (0, 0.0, False)]) == 1.0
    assert risk_ndcg([(0, 0.0, False), (1, 5.0, False), (1, 9.8, True)]) < 1.0
    p_d = softmax([s.score for s in ranked])
    assert p_d[0] > p_d[1], "the better-ranked document gets more retrieval mass"
    assert rag_marginal(p_d, [0.9, 0.1]) > 0.5

    print("vcr formulas: all checks passed")
    for s in ranked:
        print(
            f"  {s.doc_id}: cos+={s.cos_plus:.2f} bm25^={s.bm25_hat:.2f} J={s.jaccard:.2f} "
            f"R={s.relevance:.3f} sigma={s.applies} M={s.modulator:.2f} S={s.score:.3f}"
        )
    print(f"  risk gains: {[round(x, 2) for x in g]}")


if __name__ == "__main__":
    _demo()
