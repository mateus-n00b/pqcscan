"""Política de severidade dependente de data e perfil.

Transforma (algoritmo, uso, data de referência, perfil) em (regra, severidade).
Datas do NIST IR 8547 §4:
  - quantum-vulnerável: depreciado após 2030, desautorizado após 2035;
  - perfil 'federal-hva' (EO 14412 / OMB M-26-15): KEM PQC até 31/12/2030,
    assinatura PQC até 31/12/2031;
  - simétricos de 112 bits: desautorizados em 2030.
Teorema de Mosca (IR 8547 §3): se X (vida útil dos dados) + Y (tempo de migração)
ultrapassa Z (ano esperado de um CRQC), há risco "harvest now, decrypt later".
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date

from . import kb

SEVERITIES = ["INFO", "MINOR", "MAJOR", "CRITICAL", "BLOCKER"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

RULES = {
    "PQC001": "Estabelecimento de chave vulnerável a computador quântico (HNDL)",
    "PQC002": "Assinatura digital vulnerável a computador quântico",
    "PQC003": "Algoritmo quebrado ou desautorizado",
    "PQC004": "Tamanho de chave/curva insuficiente",
    "PQC005": "Modo de operação inseguro",
    "PQC006": "Padding inseguro ou desaconselhado",
    "PQC007": "Primitiva de 112 bits (desautorizada em 2030)",
    "PQC008": "Protocolo/configuração obsoleta",
    "PQC009": "Material de chave privada versionado",
    "PQC010": "Parâmetro PQC fora do recomendado",
    "PQC011": "Assinatura baseada em hash com estado (gestão de estado)",
    "PQC012": "Algoritmo fora da lista NIST / pré-padrão",
    "PQC013": "Identificador de algoritmo numérico (prejudica agilidade)",
    "PQC014": "Validação TLS/JWT desativada",
    "PQC015": "Domínio legado com dependência de TDES (EFT)",
    "PQC100": "Uso de criptografia pós-quântica (positivo)",
    "PQC101": "Uso de esquema híbrido PQC/clássico (positivo)",
    "PQC102": "Primitiva simétrica/hash aprovada",
}

# regras que medem higiene clássica (entram em D1 e nos "caps")
CLASSICAL_RULES = {"PQC003", "PQC004", "PQC005", "PQC006", "PQC007", "PQC008",
                   "PQC009", "PQC014", "PQC015", "PQC012"}


@dataclass
class Profile:
    name: str = "general"
    as_of: date = date.today()
    data_lifetime: int = 5      # X: anos que o dado precisa permanecer sigiloso
    migration_years: int = 5    # Y: tempo estimado de migração
    crqc_year: int = 2035       # Z: ano esperado de um CRQC

    @property
    def hndl_risk(self) -> bool:
        return self.as_of.year + self.data_lifetime + self.migration_years > self.crqc_year


DEPRECATE = date(2030, 12, 31)
DISALLOW = date(2035, 12, 31)
HVA_KEM = date(2030, 12, 31)
HVA_SIG = date(2031, 12, 31)
SYM112 = date(2030, 12, 31)


def _years_until(d: date, ref: date) -> float:
    return (d - ref).days / 365.25


def quantum_severity(usage: str, p: Profile) -> tuple[str, str]:
    """Severidade para algoritmo quantum-vulnerável. usage in {'kem','sig'}."""
    t = p.as_of
    if t > DISALLOW:
        return "BLOCKER", "desautorizado pelo NIST após 2035"
    if usage == "kem":
        if p.name == "federal-hva" and t > HVA_KEM:
            return "BLOCKER", "prazo OMB M-26-15 (KEM até 31/12/2030) vencido"
        if t > DEPRECATE:
            return "CRITICAL", "depreciado pelo NIST após 2030"
        if p.name == "federal-hva":
            return "CRITICAL", f"prazo HVA em {_years_until(HVA_KEM, t):.1f} anos"
        if p.hndl_risk:
            return "CRITICAL", (f"risco HNDL (Mosca: {t.year}+X{p.data_lifetime}"
                                f"+Y{p.migration_years} > Z{p.crqc_year})")
        return "MAJOR", "depreciação NIST após 2030"
    # assinatura
    if p.name == "federal-hva" and t > HVA_SIG:
        return "BLOCKER", "prazo OMB M-26-15 (assinatura até 31/12/2031) vencido"
    if t > DEPRECATE:
        return "MAJOR", "depreciado pelo NIST após 2030"
    if p.name == "federal-hva":
        return "MAJOR", f"prazo HVA em {_years_until(HVA_SIG, t):.1f} anos"
    if _years_until(DEPRECATE, t) <= 2:
        return "MAJOR", "depreciação NIST em menos de 2 anos"
    return "MINOR", "depreciação NIST após 2030 (sem risco HNDL direto)"


def assess(alg: kb.Alg, usage: str | None, p: Profile) -> list[tuple[str, str, str]]:
    """Retorna lista de (regra, severidade, mensagem) para um algoritmo detectado."""
    out: list[tuple[str, str, str]] = []
    k = alg.kind

    # --- quebrado / desautorizado (higiene clássica)
    if alg.status == "broken":
        if k == "mode":
            out.append(("PQC005", "CRITICAL", f"{alg.name}: {alg.note or 'inseguro'}"))
        elif k == "padding":
            out.append(("PQC006", "CRITICAL", f"{alg.name}: {alg.note or 'inseguro'}"))
        elif k == "protocol":
            out.append(("PQC008", "CRITICAL", f"{alg.name} é obsoleto/inseguro"))
        elif alg.id == "PRIVATE_KEY":
            out.append(("PQC009", "BLOCKER", alg.name))
        elif alg.id in ("TLS_NO_VERIFY", "JWT_NONE"):
            out.append(("PQC014", "BLOCKER", alg.name))
        elif alg.quantum == "vulnerable":
            out.append(("PQC004", "BLOCKER" if (alg.bits or 0) < 100 else "CRITICAL",
                        f"{alg.name}: {alg.note or 'parâmetro insuficiente'}"))
        else:
            sev = "BLOCKER" if (alg.bits is not None and alg.bits < 80) or alg.id in ("RC4", "DES", "MD5") \
                else "CRITICAL"
            out.append(("PQC003", sev, f"{alg.name}: {alg.note or 'não aprovado'}"))
    elif alg.status == "legacy112":
        sev = "CRITICAL" if p.as_of > SYM112 else ("MAJOR" if _years_until(SYM112, p.as_of) <= 4 else "MINOR")
        out.append(("PQC007" if alg.quantum != "vulnerable" else "PQC004", sev,
                    f"{alg.name}: {alg.note or '112 bits, desautorizado em 2030'}"))
    elif alg.status == "deprecated":
        if k == "mode":
            out.append(("PQC005", "MINOR", f"{alg.name}: {alg.fix}"))
        elif k == "padding":
            out.append(("PQC006", "MAJOR" if alg.id == "PAD_PKCS1V15" else "MINOR", f"{alg.name}: {alg.fix}"))
        elif k == "protocol":
            out.append(("PQC008", "MAJOR" if p.as_of.year >= 2029 else "MINOR", f"{alg.name}: {alg.note}"))
        elif alg.id == "EFT_TDES":
            out.append(("PQC015", "INFO", alg.fix))
    elif alg.status in ("prestandard",):
        out.append(("PQC012", "MAJOR", f"{alg.name}: {alg.fix}"))
    elif alg.status == "nonstandard":
        out.append(("PQC012", "INFO", f"{alg.name}: {alg.note or 'fora da lista NIST'}"))

    # --- exposição quântica (independe da higiene)
    if alg.quantum == "vulnerable" and alg.status != "broken":
        u = usage or ("kem" if k in ("kem", "asym") else "sig")
        sev, why = quantum_severity(u, p)
        rule = "PQC001" if u == "kem" else "PQC002"
        out.append((rule, sev, f"{alg.name} é vulnerável ao algoritmo de Shor — {why}"))
    elif alg.quantum == "vulnerable" and alg.status == "broken":
        # já reportado como quebrado; ainda conta como exposição quântica (sem duplicar severidade)
        pass

    # --- positivos / avisos PQC
    if alg.quantum == "resistant" and k in ("kem", "sig") and alg.status in ("acceptable", "pending"):
        out.append(("PQC100", "INFO", f"{alg.name}: algoritmo pós-quântico"
                    + (" (padrão em elaboração)" if alg.status == "pending" else "")))
        if alg.fix and alg.id.startswith(("ML_KEM_512", "ML_DSA_44")):
            out.append(("PQC010", "MINOR", alg.fix))
        if alg.id in ("LMS", "XMSS"):
            out.append(("PQC011", "MINOR", alg.fix))
    if alg.quantum == "hybrid" and alg.status != "prestandard":
        out.append(("PQC101", "INFO", f"{alg.name}: híbrido PQC/clássico (IR 8547 §3.2)"))
    if k in ("mode", "padding") and alg.status == "acceptable":
        out.append(("PQC102", "INFO", f"{alg.name}: aprovado"))
    if alg.quantum == "resistant" and k in ("cipher", "hash", "mac") and alg.status == "acceptable":
        out.append(("PQC102", "INFO", f"{alg.name}: categoria PQ {alg.category}"))
    return out
