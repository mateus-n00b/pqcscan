import json
import os
import re
import tempfile
import unittest
from datetime import date

from pqcscan import dinamo, kb, policy, reporters, rules, scanner, scoring

HERE = os.path.dirname(os.path.abspath(__file__))
EX = os.path.join(HERE, "..", "examples")
HEADER = os.environ.get("DINAMO_H", os.path.join(HERE, "..", "..", "dinamo.h"))
TODAY = policy.Profile(as_of=date(2026, 12, 9))


def _read(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def scan_snippet(code: str, name: str, profile=TODAY):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, name), "w") as fh:
            fh.write(code)
        return scanner.scan(d, profile)


def algs(res):
    return {f.alg for f in res.findings}


class TestDinamo(unittest.TestCase):
    @unittest.skipUnless(os.path.isfile(HEADER), "dinamo.h ausente")
    def test_numeric_tables_match_header(self):
        text = _read(HEADER)
        defs = {s: int(v) for s, v in re.findall(r"#define\s+(ALG_\w+)\s+\((\d+)\)", text)}
        for ns in (dinamo.KEY_NS, dinamo.HASH_NS):
            for val, sym in ns.items():
                self.assertEqual(defs[sym], val, f"{sym} deveria ser {defs.get(sym)}")

    @unittest.skipUnless(os.path.isfile(HEADER), "dinamo.h ausente")
    def test_header_fully_classified(self):
        cov = dinamo.coverage(_read(HEADER))
        self.assertEqual(cov["unclassified"], [])
        self.assertIn("ALG_ML_KEM_768", cov["pqc_symbols"])

    def test_numeric_id_resolved_by_call_context(self):
        code = '#include "dinamo.h"\nvoid f(){ DGenerateKey(h, "k", 2, 0, &k); DCreateHash(h, 2, 0, 0, &x); }\n'
        res = scan_snippet(code, "a.c")
        self.assertIn("3DES_112", algs(res))   # namespace de chaves: 2 = ALG_3DES_112
        self.assertIn("SHA1", algs(res))       # namespace de hash:   2 = ALG_SHA1
        self.assertTrue(any(f.rule == "PQC013" for f in res.findings))

    def test_generic_modes_need_sdk_marker(self):
        self.assertNotIn("ECB", algs(scan_snippet("int m = MODE_ECB;\n", "a.c")))
        self.assertIn("ECB", algs(scan_snippet('#include "dinamo.h"\nint m = MODE_ECB;\n', "a.c")))

    def test_pqc_functions(self):
        res = scan_snippet('#include "dinamo.h"\nint x(){return DKemEncaps(h,1,0,pk,n,o,0);}\n', "a.c")
        self.assertTrue(any(f.rule == "PQC100" for f in res.findings))


class TestDetectors(unittest.TestCase):
    def test_comments_ignored(self):
        res = scan_snippet("// usar MD5 aqui? 'md5'\n/* ALG_SHA1 */\nint x;\n", "a.c")
        self.assertEqual(res.findings, [])

    def test_python_docstring_not_code(self):
        res = scan_snippet('def f():\n    """hashlib.md5(x) é ruim"""\n    return 1\n', "a.py")
        self.assertEqual(res.findings, [])

    def test_java_transformations(self):
        self.assertEqual(set(a for a, _ in rules.match_transformation("RSA/ECB/NoPadding")), {"RSA", "PAD_NONE_RSA"})
        self.assertEqual(set(a for a, _ in rules.match_transformation("AES/GCM/NoPadding")), {"AES", "GCM"})
        res = scan_snippet('class A{void f(){Cipher.getInstance("AES");}}', "A.java")
        self.assertIn("ECB", algs(res))  # ECB implícito do JCA

    def test_rsa_keysize(self):
        res = scan_snippet("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                           "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n", "a.py")
        self.assertIn("RSA1024", algs(res))
        self.assertEqual(max(res.findings, key=lambda f: policy.SEV_RANK[f.severity]).severity, "BLOCKER")

    def test_hybrid_group_lists(self):
        res = scan_snippet('SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:!ffdhe2048");\n', "a.c")
        self.assertIn("X25519MLKEM768", algs(res))
        self.assertIn("X25519", algs(res))
        self.assertNotIn("DH_FFDHE2048", algs(res))

    def test_weak_suites(self):
        self.assertEqual(rules.match_name("DES-CBC3-SHA"), [("WEAK_SUITE", None)])
        self.assertEqual(rules.match_name("ECDHE-RSA-AES128-GCM-SHA256"), [])
        self.assertEqual(rules.match_name("LIBHACL_MD5_LIB_SHARED"), [])

    def test_suppression(self):
        res = scan_snippet("import hashlib\nh = hashlib.md5(b)  # pqcscan:ignore[PQC003] legado documentado\n", "a.py")
        self.assertEqual(res.findings, [])
        self.assertEqual(res.suppressed, 1)

    def test_nonsecurity_hotspot(self):
        res = scan_snippet("import hashlib\nh = hashlib.md5(b, usedforsecurity=False)\n", "a.py")
        self.assertEqual({f.severity for f in res.findings}, {"INFO"})

    def test_pem_private_key_and_mldsa_oid(self):
        cert = os.path.join(EX, "pqc-app", "certs", "server-mldsa.crt")
        hits = rules.pem_hits(_read(cert))
        self.assertIn("ML_DSA_65", {h.alg for h in hits})
        hits = rules.pem_hits("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n")
        self.assertIn("PRIVATE_KEY", {h.alg for h in hits})


class TestPolicy(unittest.TestCase):
    def test_timeline(self):
        rsa = kb.get("RSA3072")
        sev = lambda prof, u: [s for r, s, _ in policy.assess(rsa, u, prof) if r in ("PQC001", "PQC002")][0]  # noqa
        self.assertEqual(sev(policy.Profile(as_of=date(2036, 1, 1)), "kem"), "BLOCKER")
        self.assertEqual(sev(policy.Profile(as_of=date(2031, 6, 1)), "sig"), "MAJOR")
        hva = policy.Profile("federal-hva", as_of=date(2031, 6, 1))
        self.assertEqual(sev(hva, "kem"), "BLOCKER")   # prazo 31/12/2030 vencido
        self.assertEqual(sev(hva, "sig"), "MAJOR")     # prazo 31/12/2031 ainda não
        low = policy.Profile(as_of=date(2026, 1, 1), data_lifetime=1, migration_years=2)
        self.assertEqual(sev(low, "kem"), "MAJOR")     # sem risco HNDL por Mosca

    def test_sym112_disallowed_2030(self):
        a = kb.get("SHA224")
        self.assertEqual(policy.assess(a, None, policy.Profile(as_of=date(2031, 1, 2)))[0][1], "CRITICAL")


class TestScoring(unittest.TestCase):
    def test_examples_ordering(self):
        legacy = scoring.compute(scanner.scan(os.path.join(EX, "legacy-app"), TODAY))
        pqc = scoring.compute(scanner.scan(os.path.join(EX, "pqc-app"), TODAY))
        self.assertLessEqual(legacy.value, 4.0)   # teto por BLOCKER
        self.assertGreaterEqual(pqc.value, 8.0)
        self.assertEqual(pqc.dimensions["D1"]["score"], 10.0)

    def test_overdue_deadline_caps(self):
        hva = policy.Profile("federal-hva", as_of=date(2031, 6, 1))
        sc = scoring.compute(scanner.scan(os.path.join(EX, "pqc-app"), hva))
        self.assertEqual(sc.value, 4.0)
        self.assertIn("prazo", sc.cap)

    def test_no_crypto(self):
        sc = scoring.compute(scan_snippet("print('olá')\n", "a.py"))
        self.assertIsNone(sc.value)


class TestReporters(unittest.TestCase):
    def test_formats_are_valid(self):
        res = scanner.scan(os.path.join(EX, "legacy-app"), TODAY)
        sc = scoring.compute(res)
        s = json.loads(reporters.sarif(res, sc))
        self.assertEqual(s["version"], "2.1.0")
        self.assertTrue(s["runs"][0]["results"])
        c = json.loads(reporters.cbom(res, sc))
        self.assertEqual(c["specVersion"], "1.6")
        self.assertTrue(all(x["type"] == "cryptographic-asset" for x in c["components"]))
        so = json.loads(reporters.sonar(res, sc))
        self.assertTrue(so["issues"] and so["rules"])
        self.assertIn("<html", reporters.html_report(res, sc))

    def test_baseline_marks_new(self):
        res = scanner.scan(os.path.join(EX, "legacy-app"), TODAY)
        fps = {f.fingerprint for f in res.findings}
        scanner.apply_baseline(res, fps)
        self.assertFalse(any(f.new for f in res.findings))


if __name__ == "__main__":
    unittest.main()
