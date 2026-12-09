"""Varredura de arquivos -> achados."""
from __future__ import annotations

import fnmatch
import hashlib
import os
import re
from dataclasses import asdict, dataclass, field

from . import dinamo, kb, policy, rules

DEFAULT_EXCLUDES = [".git/*", "*/.git/*", "node_modules/*", "*/node_modules/*", "vendor/*", "*/vendor/*",
                    "third_party/*", "*/third_party/*", "build/*", "dist/*", "target/*", "*/target/*",
                    ".venv/*", "*/.venv/*", "*/_vendor/*", "site-packages/*", "*/site-packages/*", "venv/*", "__pycache__/*", "*/__pycache__/*", "*.min.js",
                    "dinamo.h", "*/dinamo.h", "package-lock.json", "*/package-lock.json"]
MAX_SIZE = 2 * 1024 * 1024
GENERIC_OF = {
    "RSA": lambda x: x.startswith("RSA") and x[3:].isdigit(),
    "ECC": lambda x: x.startswith(("SECP", "BRAINPOOL", "PRIME")) or x in ("ECDSA", "ECDH"),
    "AES": lambda x: x in ("AES128", "AES192", "AES256"),
    "ML_KEM": lambda x: x.startswith("ML_KEM_"),
    "ML_DSA": lambda x: x.startswith("ML_DSA_"),
    "SLH_DSA": lambda x: x.startswith("SLH_DSA_"),
    "SHA2": lambda x: x.startswith("SHA") and x[3:].isdigit(),
    "DH": lambda x: x.startswith("DH_"),
}
WEAK_HASHES = {"MD5", "SHA1"}
NONSEC_RE = re.compile(r"usedforsecurity\s*=\s*False|\b(etag|checksum|cache_?key|dedup\w*|content[-_]?md5|"
                       r"non[-_]?crypto\w*|uuid[35])\b", re.I)
SUPPRESS_RE = re.compile(r"pqcscan:ignore(?:\[([A-Z0-9, ]+)\])?")


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    alg: str
    alg_name: str
    file: str
    line: int
    column: int
    snippet: str
    detector: str
    confidence: str
    usage: str | None
    quantum: str | None
    kind: str
    fix: str
    fingerprint: str = ""
    new: bool = True
    refs: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


@dataclass
class ScanResult:
    root: str
    files_scanned: int
    findings: list[Finding]
    suppressed: int
    profile: policy.Profile
    crypto_files: set = field(default_factory=set)
    config_files_with_crypto: set = field(default_factory=set)


def _excluded(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, p) for p in patterns)


def iter_files(root: str, excludes: list[str]):
    if os.path.isfile(root):
        yield root, os.path.basename(root)
        return
    for dp, dns, fns in os.walk(root):
        rel_dir = os.path.relpath(dp, root)
        dns[:] = [d for d in dns if not _excluded(os.path.normpath(os.path.join(rel_dir, d)) + "/x", excludes)]
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.normpath(os.path.relpath(full, root))
            if not _excluded(rel, excludes):
                yield full, rel


def _line_col(text: str, pos: int, line_starts: list[int]) -> tuple[int, int]:
    import bisect
    i = bisect.bisect_right(line_starts, pos) - 1
    return i + 1, pos - line_starts[i] + 1


def scan_text(text: str, rel: str, lang: str) -> list[rules.Hit]:
    if lang == "pem" or "-----BEGIN " in text:
        hits = rules.pem_hits(text)
        if lang == "pem":
            return hits
    else:
        hits = []
    if lang == "config":
        return hits + rules.config_hits(text)
    code, lits = rules.strip_comments(text, lang)
    hits += rules.literal_hits(lits)
    hits += rules.api_hits(code, lang)
    if lang in ("c", "java", "cs", "py", "go", "js"):
        hits += dinamo.hits(code)
    return hits


def scan(root: str, profile: policy.Profile, excludes: list[str] | None = None,
         min_confidence: str = "medium") -> ScanResult:
    excludes = DEFAULT_EXCLUDES + (excludes or [])
    findings: list[Finding] = []
    suppressed = 0
    n = 0
    crypto_files: set[str] = set()
    cfg_files: set[str] = set()
    for full, rel in iter_files(root, excludes):
        lang = rules.detect_lang(full)
        if not lang:
            continue
        try:
            if os.path.getsize(full) > MAX_SIZE:
                continue
            with open(full, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        n += 1
        hits = scan_text(text, rel, lang)
        if not hits:
            continue
        lines = text.splitlines()
        starts = [0]
        for ln in text.splitlines(keepends=True):
            starts.append(starts[-1] + len(ln))
        seen: set = set()
        # família genérica some se houver variante específica na mesma linha (RSA vs RSA2048)
        specific = {}
        for h in hits:
            if h.alg in kb.ALGS:
                ln = _line_col(text, h.pos, starts)[0]
                specific.setdefault(ln, set()).add(h.alg)
        for h in hits:
            if h.alg in GENERIC_OF:
                ln = _line_col(text, h.pos, starts)[0]
                if any(GENERIC_OF[h.alg](x) for x in specific.get(ln, ()) if x != h.alg):
                    continue
            if min_confidence == "high" and h.confidence != "high":
                continue
            if h.alg not in kb.ALGS:
                continue
            line, col = _line_col(text, h.pos, starts)
            if (h.alg, line) in seen:
                continue
            seen.add((h.alg, line))
            src = lines[line - 1] if 0 < line <= len(lines) else ""
            sup = SUPPRESS_RE.search(src)
            alg = kb.get(h.alg)
            assessed = policy.assess(alg, h.usage, profile)
            if h.extra_rule:
                assessed.append(h.extra_rule)
            hotspot = NONSEC_RE.search(src) if alg.id in WEAK_HASHES else None
            for rule, sev, msg in assessed:
                if hotspot and rule == "PQC003":
                    if "usedforsecurity" in hotspot.group(0):
                        sev, msg = "INFO", msg + " — uso não-criptográfico declarado (usedforsecurity=False)"
                    else:
                        sev, msg = "MINOR", msg + " — contexto possivelmente não-criptográfico; revise (hotspot)"
                if sup and (not sup.group(1) or rule in [r.strip() for r in sup.group(1).split(",")]):
                    suppressed += 1
                    continue
                snippet = src.strip()[:200]
                fp = hashlib.sha1(f"{rule}|{rel}|{h.alg}|{re.sub(r'\s+', ' ', snippet)}".encode()).hexdigest()[:16]
                fix = alg.fix
                if alg.quantum == "vulnerable" and rule in ("PQC001", "PQC002"):
                    fix = kb.FIX_KEM if rule == "PQC001" else kb.FIX_SIG
                    if alg.id == "X25519":
                        fix = alg.fix
                elif rule == "PQC004" and alg.id.startswith("RSA"):
                    fix = "Use no mínimo RSA-3072 de imediato e planeje ML-KEM (FIPS 203) / ML-DSA (FIPS 204)."
                findings.append(Finding(rule, sev, msg, h.alg, alg.name, rel.replace(os.sep, "/"), line, col,
                                        snippet, h.detector, h.confidence, h.usage, alg.quantum, alg.kind,
                                        fix, fp, True, list(alg.refs)))
            if lang == "config":
                cfg_files.add(rel)
            elif alg.kind not in ("hash",) and alg.id not in ("PRIVATE_KEY",):
                crypto_files.add(rel)
    findings.sort(key=lambda f: (-policy.SEV_RANK[f.severity], f.file, f.line))
    return ScanResult(root, n, findings, suppressed, profile, crypto_files, cfg_files)


def apply_baseline(res: ScanResult, baseline_fps: set[str]) -> None:
    for f in res.findings:
        f.new = f.fingerprint not in baseline_fps
