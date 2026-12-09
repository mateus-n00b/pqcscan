"""Formatos de saída: text, json, sarif, sonar, cbom (CycloneDX 1.6), markdown, html."""
from __future__ import annotations

import html
import json
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone

from . import __version__, kb, policy
from .scanner import ScanResult
from .scoring import LEVELS, Score

SEV_ICON = {"BLOCKER": "⛔", "CRITICAL": "🔴", "MAJOR": "🟠", "MINOR": "🟡", "INFO": "🔵"}
SARIF_LEVEL = {"BLOCKER": "error", "CRITICAL": "error", "MAJOR": "warning", "MINOR": "note", "INFO": "note"}
SONAR_IMPACT = {"BLOCKER": "HIGH", "CRITICAL": "HIGH", "MAJOR": "MEDIUM", "MINOR": "LOW", "INFO": "LOW"}


def _inventory(res: ScanResult):
    inv = defaultdict(lambda: {"count": 0, "files": set(), "locations": []})
    for f in res.findings:
        e = inv[f.alg]
        loc = (f.file, f.line)
        if loc not in e["locations"]:
            e["locations"].append(loc)
            e["count"] += 1
            e["files"].add(f.file)
    return inv


def _status_label(a: kb.Alg) -> str:
    if a.quantum == "hybrid":
        return "híbrido PQ"
    if a.quantum == "resistant" and a.kind in ("kem", "sig"):
        return {"pending": "PQC (em padronização)", "prestandard": "PQC pré-padrão"}.get(a.status, "PQC")
    return {"broken": "quebrado/desautorizado", "legacy112": "112 bits (fim em 2030)",
            "deprecated": "desaconselhado", "nonstandard": "fora da lista NIST",
            "acceptable": "quantum-vulnerável" if a.quantum == "vulnerable" else "aprovado"}.get(a.status, a.status)


# ------------------------------------------------------------------ text
def text(res: ScanResult, sc: Score, show_info=False, limit=60) -> str:
    out = []
    p = res.profile
    out.append(f"pqcscan {__version__} — {res.root}")
    out.append(f"Perfil: {p.name} | data de referência: {p.as_of} | Mosca X={p.data_lifetime} "
               f"Y={p.migration_years} Z={p.crqc_year} -> risco HNDL: {'sim' if p.hndl_risk else 'não'}")
    out.append("")
    if sc.value is None:
        out.append("Nenhum uso de criptografia detectado.")
        return "\n".join(out)
    bar = "█" * int(round(sc.value * 3)) + "░" * (30 - int(round(sc.value * 3)))
    out.append(f"ÍNDICE DE MATURIDADE PQC: {sc.value:.1f}/10  [{bar}]  Nota {sc.rating}")
    out.append(f"Nível {sc.level} — {sc.level_label}: {sc.level_desc}")
    if sc.cap:
        out.append(f"  ! {sc.cap}")
    out.append("")
    for k, d in sc.dimensions.items():
        v = d["score"]
        out.append(f"  {k} {d['name']:<36} {('N/A' if v is None else f'{v:4.1f}'):>5}  (peso {int(d['weight']*100)}%)")
    for note in sc.stats.get("agility_notes", []):
        out.append(f"       {note}")
    out.append("")
    c = sc.stats["by_severity"]
    out.append("Achados: " + "  ".join(f"{s}={c.get(s, 0)}" for s in reversed(policy.SEVERITIES))
               + f"  | suprimidos={res.suppressed} | arquivos={res.files_scanned}")
    out.append("")
    out.append("Inventário (CBOM resumido):")
    inv = _inventory(res)
    for aid, e in sorted(inv.items(), key=lambda kv: (_status_label(kb.get(kv[0])), kv[0])):
        a = kb.get(aid)
        if a.kind == "other":
            continue
        out.append(f"  {a.name:<28} {_status_label(a):<24} {e['count']:>4} uso(s) em {len(e['files'])} arquivo(s)")
    out.append("")
    shown = [f for f in res.findings if show_info or f.severity != "INFO"]
    out.append(f"Achados ({len(shown)}{'' if show_info else ', sem INFO'}):")
    for f in shown[:limit]:
        tag = "" if f.new else " (baseline)"
        out.append(f"  {SEV_ICON[f.severity]} {f.severity:<8} {f.rule} {f.file}:{f.line}{tag}")
        out.append(f"      {f.message}")
        if f.fix and f.rule not in ("PQC100", "PQC101", "PQC102"):
            out.append(f"      ↳ {f.fix}")
    if len(shown) > limit:
        out.append(f"  ... e mais {len(shown) - limit} (use --format json/html para a lista completa)")
    return "\n".join(out)


# ------------------------------------------------------------------ json
def as_json(res: ScanResult, sc: Score) -> str:
    return json.dumps({
        "tool": "pqcscan", "version": __version__, "root": res.root,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "profile": {"name": res.profile.name, "as_of": str(res.profile.as_of),
                    "data_lifetime": res.profile.data_lifetime, "migration_years": res.profile.migration_years,
                    "crqc_year": res.profile.crqc_year, "hndl_risk": res.profile.hndl_risk},
        "score": sc.to_dict(),
        "findings": [f.to_dict() for f in res.findings],
    }, indent=2, ensure_ascii=False)


# ------------------------------------------------------------------ SARIF 2.1.0
def sarif(res: ScanResult, sc: Score) -> str:
    rules = [{"id": rid, "name": rid, "shortDescription": {"text": desc},
              "helpUri": "https://doi.org/10.6028/NIST.IR.8547",
              "properties": {"tags": ["security", "cryptography", "post-quantum"]}}
             for rid, desc in policy.RULES.items()]
    results = []
    for f in res.findings:
        results.append({
            "ruleId": f.rule, "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.message}" + (f" Correção: {f.fix}" if f.fix else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                "region": {"startLine": f.line, "startColumn": f.column}}}],
            "partialFingerprints": {"pqcscan/v1": f.fingerprint},
            "properties": {"severity": f.severity, "algorithm": f.alg_name, "quantum": f.quantum},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "pqcscan", "version": __version__,
                                      "informationUri": "https://doi.org/10.6028/NIST.IR.8547", "rules": rules}},
                  "results": results,
                  "properties": {"pqcMaturityIndex": sc.value, "rating": sc.rating, "level": sc.level}}],
    }, indent=2, ensure_ascii=False)


# ------------------------------------------------------------------ SonarQube Generic Issue Import
def sonar(res: ScanResult, sc: Score) -> str:
    used = {f.rule for f in res.findings if f.severity != "INFO"}
    worst = {}
    for f in res.findings:
        if f.rule in used and policy.SEV_RANK[f.severity] > policy.SEV_RANK.get(worst.get(f.rule, "INFO"), 0):
            worst[f.rule] = f.severity
    rules = [{"id": r, "name": policy.RULES[r], "description": policy.RULES[r] + " (NIST IR 8547)",
              "engineId": "pqcscan", "cleanCodeAttribute": "TRUSTWORTHY",
              "impacts": [{"softwareQuality": "SECURITY", "severity": SONAR_IMPACT[worst.get(r, "MINOR")]}]}
             for r in sorted(used)]
    issues = [{"ruleId": f.rule, "effortMinutes": 30,
               "primaryLocation": {"message": f"{f.message}. {f.fix}".strip()[:1000], "filePath": f.file,
                                   "textRange": {"startLine": f.line}}}
              for f in res.findings if f.severity != "INFO"]
    return json.dumps({"rules": rules, "issues": issues}, indent=2, ensure_ascii=False)


# ------------------------------------------------------------------ CycloneDX 1.6 CBOM
PRIMITIVE = {"kem": "kem", "sig": "signature", "cipher": "block-cipher", "hash": "hash", "mac": "mac",
             "asym": "pke", "mode": "other", "padding": "other"}


def cbom(res: ScanResult, sc: Score) -> str:
    comps = []
    for aid, e in sorted(_inventory(res).items()):
        a = kb.get(aid)
        if a.kind in ("other",):
            continue
        if a.kind == "protocol":
            cp = {"assetType": "protocol", "protocolProperties": {"type": "tls" if "TLS" in a.name or "SSL" in a.name
                                                                   else "other", "version": a.name}}
        else:
            ap = {"primitive": "key-agree" if a.id in ("ECDH", "DH", "X25519", "X448") else PRIMITIVE.get(a.kind, "other"),
                  "parameterSetIdentifier": a.name}
            if a.bits is not None:
                ap["classicalSecurityLevel"] = a.bits
            if a.category is not None:
                ap["nistQuantumSecurityLevel"] = a.category
            cp = {"assetType": "algorithm", "algorithmProperties": ap}
        comps.append({
            "type": "cryptographic-asset", "bom-ref": f"crypto/{aid}", "name": a.name,
            "cryptoProperties": cp,
            "properties": [{"name": "pqcscan:status", "value": _status_label(a)},
                           {"name": "pqcscan:quantum", "value": str(a.quantum)}],
            "evidence": {"occurrences": [{"location": f, "line": l} for f, l in e["locations"][:200]]},
        })
    return json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     "tools": {"components": [{"type": "application", "name": "pqcscan", "version": __version__}]},
                     "properties": [{"name": "pqcscan:maturityIndex", "value": str(sc.value)}]},
        "components": comps,
    }, indent=2, ensure_ascii=False)


# ------------------------------------------------------------------ Markdown (PR / job summary)
def markdown(res: ScanResult, sc: Score, limit=25) -> str:
    if sc.value is None:
        return "### pqcscan\nNenhum uso de criptografia detectado."
    c = sc.stats["by_severity"]
    md = [f"### 🔐 Maturidade PQC: **{sc.value:.1f}/10** (nota {sc.rating}) — Nível {sc.level}: {sc.level_label}", ""]
    if sc.cap:
        md.append(f"> ⚠️ {sc.cap}\n")
    md.append("| Dimensão | Nota | Peso |\n|---|---:|---:|")
    for k, d in sc.dimensions.items():
        md.append(f"| {d['name']} | {'N/A' if d['score'] is None else d['score']} | {int(d['weight']*100)}% |")
    md.append("")
    md.append(" ".join(f"{SEV_ICON[s]} {s}: **{c.get(s, 0)}**" for s in reversed(policy.SEVERITIES)))
    new = [f for f in res.findings if f.new and f.severity != "INFO"]
    md.append(f"\n**Achados novos (fora do baseline): {len(new)}**\n")
    if new:
        md.append("| Sev. | Regra | Local | Achado |\n|---|---|---|---|")
        for f in new[:limit]:
            md.append(f"| {SEV_ICON[f.severity]} {f.severity} | {f.rule} | `{f.file}:{f.line}` | {f.message} |")
    return "\n".join(md)


# ------------------------------------------------------------------ HTML
def html_report(res: ScanResult, sc: Score) -> str:
    e = html.escape
    if sc.value is None:
        return "<!DOCTYPE html><meta charset=utf-8><title>pqcscan</title><p>Nenhum uso de criptografia detectado."
    color = "#1a7f37" if sc.value >= 7.5 else "#9a6700" if sc.value >= 4 else "#cf222e"
    dims = "".join(
        f"<div class=dim><span>{e(d['name'])} <small>({int(d['weight']*100)}%)</small></span>"
        f"<div class=bar><i style='width:{0 if d['score'] is None else d['score']*10}%'></i></div>"
        f"<b>{'N/A' if d['score'] is None else d['score']}</b></div>" for d in sc.dimensions.values())
    c = sc.stats["by_severity"]
    sev = "".join(f"<div class='sev s-{s}'><b>{c.get(s, 0)}</b>{s}</div>" for s in reversed(policy.SEVERITIES))
    inv_rows = "".join(
        f"<tr><td>{e(kb.get(a).name)}</td><td>{e(kb.get(a).kind)}</td><td class='st st-{kb.get(a).status}"
        f"{' q' if kb.get(a).quantum == 'vulnerable' else ''}'>{e(_status_label(kb.get(a)))}</td>"
        f"<td>{'' if kb.get(a).category is None else kb.get(a).category}</td><td>{v['count']}</td>"
        f"<td>{len(v['files'])}</td></tr>"
        for a, v in sorted(_inventory(res).items(), key=lambda kv: kb.get(kv[0]).kind) if kb.get(a).kind != "other")
    rows = "".join(
        f"<tr class='r-{f.severity}'><td><span class='pill s-{f.severity}'>{f.severity}</span></td><td>{f.rule}</td>"
        f"<td><code>{e(f.file)}:{f.line}</code></td><td>{e(f.message)}<br><small>{e(f.fix) if f.rule[:5] != 'PQC10' else ''}"
        f"</small><pre>{e(f.snippet)}</pre></td></tr>" for f in res.findings)
    levels = "".join(f"<li class='{'on' if l[1] == sc.level else ''}'><b>{l[1]}</b> {e(l[2])} "
                     f"<small>≥{l[0]}</small></li>" for l in reversed(LEVELS))
    p = res.profile
    return f"""<!DOCTYPE html><html lang=pt-BR><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>pqcscan — Maturidade PQC</title><style>
:root{{--fg:#1f2328;--mut:#59636e;--bd:#d1d9e0;--bg:#fff;--soft:#f6f8fa}}
@media(prefers-color-scheme:dark){{:root{{--fg:#e6edf3;--mut:#9198a1;--bd:#3d444d;--bg:#0d1117;--soft:#151b23}}}}
body{{font:14px/1.5 system-ui,sans-serif;color:var(--fg);background:var(--bg);margin:0;padding:24px;max-width:1200px;margin:auto}}
h1{{font-size:20px;margin:0 0 4px}}.mut{{color:var(--mut)}}.grid{{display:grid;grid-template-columns:220px 1fr 260px;gap:24px;margin:20px 0}}
.gauge{{border:1px solid var(--bd);border-radius:12px;padding:16px;text-align:center}}
.gauge .v{{font-size:56px;font-weight:700;color:{color};line-height:1}}.gauge .r{{font-size:13px;color:var(--mut)}}
.dim{{display:grid;grid-template-columns:260px 1fr 40px;align-items:center;gap:10px;margin:6px 0}}
.bar{{height:10px;background:var(--soft);border-radius:5px;overflow:hidden;border:1px solid var(--bd)}}.bar i{{display:block;height:100%;background:{color}}}
ol{{list-style:none;padding:0;margin:0}}ol li{{padding:3px 8px;border-radius:6px;color:var(--mut)}}ol li.on{{background:var(--soft);color:var(--fg);outline:1px solid var(--bd)}}
.sevs{{display:flex;gap:8px;margin:12px 0}}.sev{{flex:1;border:1px solid var(--bd);border-radius:8px;padding:8px;text-align:center;font-size:12px}}.sev b{{display:block;font-size:22px}}
table{{border-collapse:collapse;width:100%;margin:8px 0 24px}}td,th{{border-bottom:1px solid var(--bd);padding:6px 8px;text-align:left;vertical-align:top}}th{{background:var(--soft)}}
pre{{margin:4px 0 0;font-size:12px;white-space:pre-wrap;color:var(--mut)}}.pill{{font-size:11px;padding:1px 6px;border-radius:10px;color:#fff}}
.s-BLOCKER{{background:#82071e;color:#fff}}.s-CRITICAL{{background:#cf222e;color:#fff}}.s-MAJOR{{background:#bc4c00;color:#fff}}.s-MINOR{{background:#9a6700;color:#fff}}.s-INFO{{background:#0969da;color:#fff}}
.sev.s-INFO,.sev.s-MINOR,.sev.s-MAJOR,.sev.s-CRITICAL,.sev.s-BLOCKER{{color:#fff}}
.st-broken{{color:#cf222e;font-weight:600}}.st-legacy112{{color:#bc4c00}}.q{{color:#9a6700}}
#f{{margin:8px 0;padding:6px;width:300px;border:1px solid var(--bd);border-radius:6px;background:var(--bg);color:var(--fg)}}
</style></head><body>
<h1>Índice de Maturidade Criptográfica Pós-Quântica</h1>
<div class=mut>{e(res.root)} · perfil <b>{e(p.name)}</b> · referência {p.as_of} · Mosca X={p.data_lifetime}, Y={p.migration_years}, Z={p.crqc_year}
(risco HNDL: {'sim' if p.hndl_risk else 'não'}) · {res.files_scanned} arquivos · base: NIST IR 8547</div>
<div class=grid><div class=gauge><div class=v>{sc.value:.1f}</div><div class=r>de 10 · nota {sc.rating}</div>
<p><b>Nível {sc.level}: {e(sc.level_label)}</b><br><small class=mut>{e(sc.level_desc)}</small></p>{f'<p><small>⚠️ {e(sc.cap)}</small></p>' if sc.cap else ''}</div>
<div>{dims}<div class=mut style="margin-top:8px">{'<br>'.join(e(x) for x in sc.stats.get('agility_notes', []))}</div><div class=sevs>{sev}</div></div>
<ol>{levels}</ol></div>
<h2>Inventário criptográfico</h2><table><tr><th>Algoritmo</th><th>Tipo</th><th>Status</th><th>Cat. PQ</th><th>Usos</th><th>Arquivos</th></tr>{inv_rows}</table>
<h2>Achados</h2><input id=f placeholder="filtrar (ex.: CRITICAL, RSA, src/)"><table id=t><tr><th>Sev.</th><th>Regra</th><th>Local</th><th>Descrição / correção</th></tr>{rows}</table>
<script>document.getElementById('f').oninput=e=>{{const q=e.target.value.toLowerCase();for(const r of document.querySelectorAll('#t tr[class]'))r.style.display=r.textContent.toLowerCase().includes(q)?'':'none'}}</script>
</body></html>"""
