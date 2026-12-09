"""Interface de linha de comando."""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import date

from . import __version__, dinamo, policy, reporters, scanner, scoring

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None

FORMATS = {"text": reporters.text, "json": reporters.as_json, "sarif": reporters.sarif,
           "sonar": reporters.sonar, "cbom": reporters.cbom, "markdown": reporters.markdown,
           "html": reporters.html_report}


def load_config(path: str | None, root: str) -> dict:
    cand = path or os.path.join(root if os.path.isdir(root) else os.path.dirname(root) or ".", ".pqcscan.toml")
    if tomllib and os.path.isfile(cand):
        with open(cand, "rb") as fh:
            return tomllib.load(fh).get("pqcscan", {})
    return {}


def cmd_scan(a) -> int:
    cfg = load_config(a.config, a.path)
    g = lambda k, d=None: getattr(a, k) if getattr(a, k, None) is not None else cfg.get(k, d)  # noqa: E731
    prof = policy.Profile(
        name=g("profile", "general"),
        as_of=date.fromisoformat(str(g("as_of"))) if g("as_of") else date.today(),
        data_lifetime=int(g("data_lifetime", 5)),
        migration_years=int(g("migration_years", 5)),
        crqc_year=int(g("crqc_year", 2035)),
    )
    res = scanner.scan(a.path, prof, excludes=(a.exclude or []) + cfg.get("exclude", []),
                       min_confidence=g("min_confidence", "medium"))
    if a.baseline and os.path.isfile(a.baseline):
        with open(a.baseline) as fh:
            scanner.apply_baseline(res, set(json.load(fh).get("fingerprints", [])))
    sc = scoring.compute(res)

    if a.write_baseline:
        with open(a.write_baseline, "w") as fh:
            json.dump({"tool": "pqcscan", "fingerprints": sorted({f.fingerprint for f in res.findings})}, fh, indent=1)

    outputs = a.output or []
    if not outputs or not any(o.startswith("text=") or "=" not in o for o in outputs):
        print(reporters.text(res, sc, show_info=a.show_info))
    for spec in outputs:
        fmt, _, dest = spec.partition("=")
        if fmt not in FORMATS:
            print(f"formato desconhecido: {fmt}", file=sys.stderr)
            return 2
        content = FORMATS[fmt](res, sc)
        if dest and dest != "-":
            with open(dest, "w", encoding="utf-8") as fh:
                fh.write(content)
            print(f"[pqcscan] {fmt} -> {dest}", file=sys.stderr)
        else:
            print(content)

    # ---------------- quality gate
    fail = []
    fail_under = g("fail_under")
    if fail_under is not None and sc.value is not None and sc.value < float(fail_under):
        fail.append(f"índice {sc.value} < {fail_under}")
    fail_on = g("fail_on")
    if fail_on:
        th = policy.SEV_RANK[fail_on.upper()]
        pool = [f for f in res.findings if (f.new or not a.new_only)]
        bad = [f for f in pool if policy.SEV_RANK[f.severity] >= th]
        if bad:
            fail.append(f"{len(bad)} achado(s) {'novo(s) ' if a.new_only else ''}com severidade >= {fail_on.upper()}")
    if fail:
        print("\n[pqcscan] QUALITY GATE: FALHOU — " + "; ".join(fail), file=sys.stderr)
        return 1
    if fail_under is not None or fail_on:
        print("\n[pqcscan] QUALITY GATE: OK", file=sys.stderr)
    return 0


def cmd_coverage(a) -> int:
    with open(a.header, encoding="utf-8", errors="replace") as fh:
        cov = dinamo.coverage(fh.read())
    print(f"dinamo.h: {cov['total']} símbolos ALG_* | classificados: {cov['classified']} | "
          f"não-cripto ignorados: {cov['ignored_non_crypto']} | NÃO classificados: {len(cov['unclassified'])}")
    print(f"Símbolos PQC suportados pelo HSM: {', '.join(cov['pqc_symbols'])}")
    for s in cov["unclassified"]:
        print(f"  ? {s}")
    return 1 if cov["unclassified"] and a.strict else 0


def cmd_rules(_a) -> int:
    for r, d in policy.RULES.items():
        print(f"{r}  {d}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="pqcscan", description="Maturidade criptográfica pós-quântica (NIST IR 8547)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="varre um diretório/arquivo")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("-o", "--output", action="append",
                   help="FORMATO[=arquivo]; formatos: " + ", ".join(FORMATS) + " (repetível)")
    s.add_argument("--config", help="arquivo .pqcscan.toml")
    s.add_argument("--profile", choices=["general", "federal-hva"])
    s.add_argument("--as-of", dest="as_of", help="data de referência AAAA-MM-DD (simular o futuro)")
    s.add_argument("--data-lifetime", dest="data_lifetime", type=int, help="Mosca X: anos de sigilo dos dados")
    s.add_argument("--migration-years", dest="migration_years", type=int, help="Mosca Y: anos para migrar")
    s.add_argument("--crqc-year", dest="crqc_year", type=int, help="Mosca Z: ano estimado de um CRQC")
    s.add_argument("--fail-under", dest="fail_under", type=float, help="falha se índice < valor")
    s.add_argument("--fail-on", dest="fail_on", choices=[x.lower() for x in policy.SEVERITIES] + policy.SEVERITIES)
    s.add_argument("--new-only", action="store_true", help="--fail-on considera só achados fora do baseline")
    s.add_argument("--baseline", help="JSON de baseline (achados conhecidos)")
    s.add_argument("--write-baseline", dest="write_baseline", help="grava baseline com os achados atuais")
    s.add_argument("--exclude", action="append", help="glob a excluir (repetível)")
    s.add_argument("--min-confidence", dest="min_confidence", choices=["medium", "high"])
    s.add_argument("--show-info", action="store_true", help="exibe achados INFO (positivos) no console")
    s.set_defaults(func=cmd_scan)

    c = sub.add_parser("dinamo-coverage", help="verifica se a base de regras cobre um dinamo.h")
    c.add_argument("header")
    c.add_argument("--strict", action="store_true")
    c.set_defaults(func=cmd_coverage)

    r = sub.add_parser("rules", help="lista regras")
    r.set_defaults(func=cmd_rules)

    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in ("scan", "dinamo-coverage", "rules", "-h", "--help", "--version"):
        argv.insert(0, "scan")
    a = p.parse_args(argv or ["scan"])
    return a.func(a)
