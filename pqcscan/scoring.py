"""Índice de Maturidade Criptográfica Pós-Quântica (IMC-PQ), 0-10.

Quatro dimensões explicáveis (cada uma 0-10), combinadas por média ponderada.
Dimensões sem evidência (N/A) saem da média e os pesos são renormalizados.

  D1 Higiene clássica       (30%)  penalidades por achados de regras clássicas,
                                   deduplicadas por (regra, algoritmo, arquivo):
                                   10·exp(-P/8), BLOCKER=4, CRITICAL=2, MAJOR=1, MINOR=0.3
  D2 Prontidão quântica     (35%)  fração ponderada de usos assimétricos que já são
                                   PQC ou híbridos. KEM pesa 2 (HNDL), assinatura 1,
                                   uso indefinido 1.5. Pré-padrão (Kyber...) vale 0.5.
  D3 Robustez simétrica     (15%)  média da categoria PQ de cifras/hashes/MACs
                                   (cat5=10 ... cat1=6, 112 bits=3, quebrado=0).
  D4 Agilidade criptográfica(20%)  heurística: dispersão de uso por arquivos,
                                   externalização em configuração, coexistência
                                   clássico+PQC, IDs numéricos "mágicos".

Tetos ("quality caps"): qualquer BLOCKER de higiene clássica limita o índice a 4.0;
qualquer CRITICAL clássico limita a 6.0. Exposição quântica só aplica teto (4.0)
quando o prazo venceu (BLOCKER: pós-2035, ou prazos HVA); antes disso ela já está
medida em D2 e não é penalizada em dobro.
"""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field

from . import kb, policy
from .scanner import ScanResult

WEIGHTS = {"D1": 0.30, "D2": 0.35, "D3": 0.15, "D4": 0.20}
NAMES = {"D1": "Higiene clássica", "D2": "Prontidão quântica (PQC/híbrido)",
         "D3": "Robustez simétrica (categoria PQ)", "D4": "Agilidade criptográfica"}
PENALTY = {"BLOCKER": 4.0, "CRITICAL": 2.0, "MAJOR": 1.0, "MINOR": 0.3, "INFO": 0.0}

LEVELS = [  # (limite inferior, nível, rótulo, descrição)
    (9.0, 5, "Quantum-safe / Ágil", "PQC predominante, higiene impecável, troca de algoritmos barata."),
    (7.5, 4, "Quantum-ready", "PQC/híbrido na maior parte do estabelecimento de chaves; resíduos clássicos planejados."),
    (6.0, 3, "Em transição", "Adoção PQC iniciada (híbridos/pilotos); inventário e plano existentes."),
    (4.0, 2, "Higiene clássica", "Sem fragilidades graves, mas dependente de RSA/ECC — exposto a HNDL."),
    (2.0, 1, "Legado", "Algoritmos quebrados/obsoletos em uso; ação corretiva necessária."),
    (0.0, 0, "Crítico", "Fragilidades graves e generalizadas."),
]


@dataclass
class Score:
    value: float | None
    rating: str
    level: int | None
    level_label: str
    level_desc: str
    dimensions: dict = field(default_factory=dict)
    cap: str | None = None
    stats: dict = field(default_factory=dict)

    def to_dict(self):
        return self.__dict__


def rating_letter(v: float | None) -> str:
    if v is None:
        return "-"
    return "A" if v >= 8.5 else "B" if v >= 7 else "C" if v >= 5 else "D" if v >= 3 else "E"


def compute(res: ScanResult) -> Score:
    F = res.findings
    if not F:
        return Score(None, "-", None, "N/A", "Nenhum uso de criptografia detectado.", {},
                     None, {"files_scanned": res.files_scanned})

    # ---------------- D1
    seen = set()
    P = 0.0
    worst_classical = "INFO"
    for f in F:
        if f.rule not in policy.CLASSICAL_RULES:
            continue
        key = (f.rule, f.alg, f.file)
        if key in seen:
            continue
        seen.add(key)
        P += PENALTY[f.severity]
        if policy.SEV_RANK[f.severity] > policy.SEV_RANK[worst_classical]:
            worst_classical = f.severity
    d1 = 10 * math.exp(-P / 8)

    # ---------------- D2
    asym = {}
    for f in F:
        a = kb.get(f.alg)
        if a.kind not in ("kem", "sig", "asym"):
            continue
        if a.quantum not in ("vulnerable", "resistant", "hybrid"):
            continue
        usage = f.usage or (a.kind if a.kind in ("kem", "sig") else None)
        asym[(a.id, f.file)] = (a, usage)
    if asym:
        num = den = 0.0
        for a, usage in asym.values():
            w = 2.0 if usage == "kem" else 1.0 if usage == "sig" else 1.5
            credit = 0.0
            if a.quantum in ("resistant", "hybrid"):
                credit = 0.5 if a.status == "prestandard" else 1.0
            num += w * credit
            den += w
        d2 = 10 * num / den
        pq_asym = sum(1 for a, _ in asym.values() if a.quantum in ("resistant", "hybrid"))
    else:
        d2 = None
        pq_asym = 0

    # ---------------- D3
    sym = {}
    for f in F:
        a = kb.get(f.alg)
        if a.kind in ("cipher", "hash", "mac"):
            sym[(a.id, f.file)] = a
    if sym:
        vals = []
        for a in sym.values():
            if a.status == "broken":
                vals.append(0.0)
            elif a.status == "legacy112":
                vals.append(3.0)
            else:
                vals.append(kb.CATEGORY_SCORE.get(a.category if a.category is not None else 1, 6.0))
        d3 = sum(vals) / len(vals)
    else:
        d3 = None

    # ---------------- D4
    n_files = max(1, len(res.crypto_files))
    d4 = 10 - 2 * math.log2(n_files)
    d4 = max(3.0, d4)
    bonus = []
    if res.config_files_with_crypto:
        d4 += 1.5
        bonus.append("+1.5 algoritmos externalizados em configuração")
    families = defaultdict(set)
    for a, usage in asym.values():
        families[usage or "asym"].add(a.quantum)
    if any("vulnerable" in q and ({"resistant", "hybrid"} & q) for q in families.values()):
        d4 += 1.5
        bonus.append("+1.5 coexistência clássico+PQC (suporte a negociação/transição)")
    numeric = sum(1 for f in F if f.rule == "PQC013")
    if numeric:
        d4 -= min(3.0, 0.5 * numeric)
        bonus.append(f"-{min(3.0, 0.5 * numeric):.1f} IDs numéricos de algoritmo")
    d4 = max(0.0, min(10.0, d4))

    dims = {"D1": d1, "D2": d2, "D3": d3, "D4": d4}
    wsum = sum(WEIGHTS[k] for k, v in dims.items() if v is not None)
    value = sum(WEIGHTS[k] * v for k, v in dims.items() if v is not None) / wsum

    cap = None
    overdue = any(f.rule in ("PQC001", "PQC002") and f.severity == "BLOCKER" for f in F)
    if overdue and value > 4.0:
        value, cap = 4.0, "teto 4.0: algoritmo quantum-vulnerável após prazo regulatório (desautorizado)"
    elif worst_classical == "BLOCKER" and value > 4.0:
        value, cap = 4.0, "teto 4.0: há achado BLOCKER de higiene clássica"
    elif worst_classical == "CRITICAL" and value > 6.0:
        value, cap = 6.0, "teto 6.0: há achado CRITICAL de higiene clássica"
    value = round(value, 1)

    lvl = next(l for l in LEVELS if value >= l[0])
    sev_count = defaultdict(int)
    for f in F:
        sev_count[f.severity] += 1
    stats = {
        "files_scanned": res.files_scanned,
        "files_with_crypto": len(res.crypto_files),
        "findings": len(F),
        "by_severity": dict(sev_count),
        "asymmetric_usages": len(asym),
        "pqc_or_hybrid_usages": pq_asym,
        "classical_penalty_points": round(P, 1),
        "agility_notes": bonus,
        "suppressed": res.suppressed,
    }
    return Score(value, rating_letter(value), lvl[1], lvl[2], lvl[3],
                 {k: {"name": NAMES[k], "weight": WEIGHTS[k],
                      "score": None if v is None else round(v, 1)} for k, v in dims.items()},
                 cap, stats)
