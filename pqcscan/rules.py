"""Detectores genéricos (sem dependências externas).

Estratégia em três camadas, para reduzir falsos positivos:
  1. *Literais*: strings no código comparadas de forma ANCORADA a nomes de
     algoritmos ("SHA1withRSA", "AES/ECB/PKCS5Padding", "ML-KEM-768",
     "X25519MLKEM768:X25519"...). Comentários são ignorados.
  2. *APIs*: padrões específicos por linguagem (hashlib.md5, EVP_des_ede3_cbc,
     rsa.GenerateKey(rand, 1024), ec.SECP256R1(), crypto/mlkem...).
  3. *Configuração*: tokens em linhas com palavras-chave cripto (nginx, sshd,
     openssl.cnf, YAML/properties) e certificados/chaves PEM (varredura de OIDs).
"""
from __future__ import annotations

import base64
import functools
import re
from dataclasses import dataclass

from . import kb


@dataclass
class Hit:
    alg: str
    pos: int                  # offset no texto
    usage: str | None = None  # 'kem' | 'sig' | None
    detector: str = ""
    confidence: str = "high"
    extra_rule: tuple | None = None  # (regra, severidade, mensagem) adicional


LANG_BY_EXT = {
    **{e: "c" for e in (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm")},
    **{e: "java" for e in (".java", ".kt", ".kts", ".scala", ".groovy")},
    ".cs": "cs", ".py": "py", ".go": "go", ".rs": "rust",
    **{e: "js" for e in (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")},
    **{e: "config" for e in (".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".toml",
                             ".properties", ".json", ".xml", ".env", ".tf")},
    **{e: "pem" for e in (".pem", ".crt", ".cer", ".key", ".pub", ".csr")},
}
CONFIG_NAMES = {"sshd_config", "ssh_config", "nginx.conf", "httpd.conf", "openssl.cnf",
                "haproxy.cfg", "Dockerfile"}


def detect_lang(path: str) -> str | None:
    import os
    base = os.path.basename(path)
    if base in CONFIG_NAMES:
        return "config"
    _, ext = os.path.splitext(base)
    return LANG_BY_EXT.get(ext.lower())


# =============================================================== Tokenização
def strip_comments(text: str, lang: str) -> tuple[str, list[tuple[int, str]]]:
    """Retorna (texto com comentários trocados por espaços, [(offset, literal)]).
    Preserva offsets/linhas. Máquina de estados simples, suficiente p/ C-like e Python."""
    out = list(text)
    lits: list[tuple[int, str]] = []
    i, n = 0, len(text)
    hash_comment = lang in ("py", "config")
    c_comment = lang in ("c", "java", "cs", "go", "js", "rust")
    while i < n:
        ch = text[i]
        if c_comment and text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif c_comment and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        elif hash_comment and ch == "#":
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif ch in "\"'`" and not (lang == "rust" and ch == "'"):
            if lang == "py" and text.startswith(ch * 3, i):
                q = ch * 3
                j = text.find(q, i + 3)
                j = n if j < 0 else j
                lits.append((i + 3, text[i + 3:j]))
                for k in range(i + 3, j):  # docstrings não são código
                    if out[k] != "\n":
                        out[k] = " "
                i = j + 3
                continue
            if ch == "'" and lang in ("c", "java", "cs") and i + 2 < n and text[i + 2] == "'":
                i += 3  # literal de caractere
                continue
            j = i + 1
            while j < n and text[j] != ch:
                if text[j] == "\\" and ch != "`":
                    j += 1
                elif text[j] == "\n" and ch != "`":
                    break
                j += 1
            lits.append((i + 1, text[i + 1:j]))
            i = j + 1
        else:
            i += 1
    return "".join(out), lits


# =============================================================== Nomes de algoritmos
def _mode(m):
    m = (m or "").lower()
    return {"ecb": "ECB", "cbc": "CBC", "ctr": "CTR", "gcm": "GCM", "ofb": "OFB",
            "wrap": "KW", "wrap-pad": "KW", "kw": "KW", "kwp": "KW"}.get(m)


HASHMAP = {"md5": "MD5", "sha1": "SHA1", "sha224": "SHA224", "sha256": "SHA256",
           "sha384": "SHA384", "sha512": "SHA512", "sha512/224": "SHA512_224",
           "sha512/256": "SHA512_256", "sha3224": "SHA3_224", "sha3256": "SHA3_256",
           "sha3384": "SHA3_384", "sha3512": "SHA3_512", "shake128": "SHAKE128",
           "shake256": "SHAKE256", "sha2": "SHA2"}


def _hash_id(s: str) -> str | None:
    return HASHMAP.get(re.sub(r"[-_ ]", "", s.lower()))


CURVES = {
    "p256": "SECP256R1", "prime256v1": "SECP256R1", "secp256r1": "SECP256R1", "nistp256": "SECP256R1",
    "p384": "SECP384R1", "secp384r1": "SECP384R1", "nistp384": "SECP384R1",
    "p521": "SECP521R1", "secp521r1": "SECP521R1", "nistp521": "SECP521R1",
    "p224": "SECP224R1", "secp224r1": "SECP224R1", "nistp224": "SECP224R1",
    "p192": "SECP192R1", "prime192v1": "SECP192R1", "secp192r1": "SECP192R1",
    "secp256k1": "SECP256K1", "secp224k1": "SECP224K1", "secp192k1": "SECP192K1",
    "secp160r1": "SECP160R1", "secp160k1": "SECP160K1",
}

def _curve_id(s: str) -> str | None:
    k = re.sub(r"[-_]", "", s.lower())
    if k in CURVES:
        return CURVES[k]
    return k.upper() if k.upper() in kb.ALGS else None


# (regex ancorada, função -> [(alg, usage)])
NAME_RULES: list[tuple[re.Pattern, object]] = []


def _n(pattern, fn):
    NAME_RULES.append((re.compile(r"^(?:" + pattern + r")$", re.I), fn))


def _c(*ids, usage=None):
    return lambda m: [(i, usage) for i in ids]


# --- PQC e híbridos (antes dos genéricos)
_n(r"x25519[-_]?mlkem[-_]?768", _c("X25519MLKEM768"))
_n(r"secp256r1[-_]?mlkem[-_]?768|p256[-_]?mlkem768", _c("SECP256R1MLKEM768"))
_n(r"secp384r1[-_]?mlkem[-_]?1024|p384[-_]?mlkem1024", _c("SECP384R1MLKEM1024"))
_n(r"mlkem768x25519-sha256", _c("MLKEM768X25519_SSH"))
_n(r"sntrup761x25519-sha512(@openssh\.com)?", _c("SNTRUP761X25519_SSH"))
_n(r"x25519[-_]?kyber[-_]?768([-_]?draft00)?", _c("X25519KYBER768_PRE"))
_n(r"id-mldsa\d+-[\w-]+|mldsa\d+[-_](rsa|ecdsa|ed25519|ed448)[\w-]*", _c("COMPOSITE_SIG", usage="sig"))
_n(r"ml[-_]?kem[-_]?(512|768|1024)", lambda m: [(f"ML_KEM_{m.group(1)}", "kem")])
_n(r"ml[-_]?kem", _c("ML_KEM", usage="kem"))
_n(r"ml[-_]?dsa[-_]?(44|65|87)", lambda m: [(f"ML_DSA_{m.group(1)}", "sig")])
_n(r"ml[-_]?dsa", _c("ML_DSA", usage="sig"))
_n(r"slh[-_]?dsa[-_]?(sha2|shake)[-_]?(128|192|256)([sf])",
   lambda m: [(f"SLH_DSA_{m.group(1).upper()}_{m.group(2)}{m.group(3).upper()}", "sig")])
_n(r"slh[-_]?dsa", _c("SLH_DSA", usage="sig"))
_n(r"(hss|lms)([-_]\w+)?", _c("LMS", usage="sig"))
_n(r"xmss(mt)?([-_]\w+)?", _c("XMSS", usage="sig"))
_n(r"hqc([-_]?\d+)?", _c("HQC", usage="kem"))
_n(r"falcon[-_]?(512|1024)?|fn[-_]?dsa([-_]\d+)?", _c("FN_DSA", usage="sig"))
_n(r"kyber[-_]?(512|768|1024)?", _c("KYBER_PRE", usage="kem"))
_n(r"dilithium[-_]?[235]?(-aes)?", _c("DILITHIUM_PRE", usage="sig"))
_n(r"sphincs\+?[\w+-]*", _c("SPHINCS_PRE", usage="sig"))
_n(r"sntrup761", _c("NTRU_PRIME", usage="kem"))

# --- JWT/JOSE
_n(r"HS(256|384|512)", lambda m: [(f"HMAC_SHA{m.group(1)}", None)])
_n(r"RS(256|384|512)", lambda m: [("RSA", "sig"), (f"SHA{m.group(1)}", None), ("PAD_PKCS1V15", None)])
_n(r"PS(256|384|512)", lambda m: [("RSA", "sig"), (f"SHA{m.group(1)}", None), ("PAD_PSS", None)])
_n(r"ES256K", _c("SECP256K1", usage="sig"))
_n(r"ES(256|384|512)", lambda m: [({"256": "SECP256R1", "384": "SECP384R1", "512": "SECP521R1"}[m.group(1)], "sig")])
_n(r"RSA-OAEP(-256)?", lambda m: [("RSA", "kem"), ("PAD_OAEP" if m.group(1) else "PAD_OAEP_SHA1", None)])
_n(r"RSA1_5", _c("RSA", "PAD_PKCS1V15", usage="kem"))
_n(r"ECDH-ES(\+A\d+KW)?", _c("ECDH", usage="kem"))

# --- assinaturas "HASHwithALG"
def _with(m):
    h = _hash_id(m.group(1)) or None
    alg = m.group(2).lower()
    res = [(h, None)] if h else []
    if alg.startswith("rsa"):
        res.append(("RSA", "sig"))
        if "mgf1" in alg or "pss" in alg:
            res.append(("PAD_PSS", None))
    elif "ecdsa" in alg:
        res.append(("ECDSA", "sig"))
    elif alg == "dsa":
        res.append(("DSA", "sig"))
    return res


_n(r"(md5|sha-?\d+|sha3-\d+|sha512/\d+)with(rsa(andmgf1|/pss|encryption)?|ecdsa|plain-ecdsa|dsa)", _with)
_n(r"(md5|sha\d+|sha3_\d+)WithRSAEncryption", _with)

# --- hashes / MACs
_n(r"md5", _c("MD5"))
_n(r"sha-?1|sha", _c("SHA1"))
_n(r"sha-?(224|256|384|512)|sha-?512/(224|256)|sha3-?(224|256|384|512)|shake-?(128|256)",
   lambda m: [(_hash_id(m.group(0)), None)])
_n(r"hmac-?md5", _c("HMAC_MD5"))
_n(r"hmac-?sha-?1|hmacsha1", _c("HMAC_SHA1"))
_n(r"hmac-?sha-?(224|256|384|512)", lambda m: [(f"HMAC_SHA{m.group(1)}", None)])
_n(r"hmac-?sha3-?\d+", _c("HMAC_SHA3"))
_n(r"ascon-?hash256", _c("ASCON_HASH256"))
_n(r"ascon-?aead128", _c("ASCON_AEAD128"))

# --- cifras (nomes OpenSSL / JCA / Node)
_n(r"des(-(ecb|cbc|cfb|ofb))?", lambda m: [("DES", None)] + ([(_mode(m.group(2)), None)] if _mode(m.group(2)) else []))
_n(r"des-ede3(-(ecb|cbc|cfb|ofb))?|desede|des3|3des|tripledes|tdea|tdes",
   lambda m: [("3DES_168", None)] + ([(_mode(m.group(2)), None)] if m.group(2) and _mode(m.group(2)) else []))
_n(r"des-ede(-(ecb|cbc))?", _c("3DES_112"))
_n(r"desx(-cbc)?", _c("DESX"))
_n(r"rc4(-\d+)?|arc4|arcfour", _c("RC4"))
_n(r"rc2(-\w+)?|rc5(-\w+)?", _c("RC2"))
_n(r"bf-(ecb|cbc|cfb|ofb)|blowfish", _c("BLOWFISH"))
_n(r"aes-?(128|192|256)?[-_]?(ecb|cbc|ctr|gcm|ofb|cfb|ccm|wrap|wrap-pad|kw|kwp)?",
   lambda m: [(f"AES{m.group(1)}" if m.group(1) else "AES", None)]
   + ([(_mode(m.group(2)), None)] if _mode(m.group(2)) else []))
_n(r"id-aes(128|192|256)-(wrap|wrap-pad|gcm)", lambda m: [(f"AES{m.group(1)}", None), (_mode(m.group(2)) or "GCM", None)])
_n(r"chacha20(-poly1305)?|xchacha20-poly1305", _c("CHACHA20"))

# --- assimétricos clássicos
_n(r"rsa", _c("RSA"))
_n(r"rsa-?(\d{3,4})", lambda m: [(kb.rsa_from_bits(int(m.group(1))), None)])
_n(r"rsassa-pss|rsa-pss|rsapss", _c("RSA", "PAD_PSS", usage="sig"))
_n(r"rsa-?oaep", _c("RSA", "PAD_OAEP", usage="kem"))
_n(r"ec|elliptic ?curve", _c("ECC"))
_n(r"ecdsa", _c("ECDSA", usage="sig"))
_n(r"ecdhe?|ecdh_?(p|x)?\d*", _c("ECDH", usage="kem"))
_n(r"dhe?|diffie-?hellman|ffdhe", _c("DH", usage="kem"))
_n(r"ffdhe(2048|3072|4096|6144|8192)", lambda m: [(kb.dh_from_bits(int(m.group(1))), "kem")])
_n(r"dsa", _c("DSA", usage="sig"))
_n(r"ed25519|eddsa|ssh-ed25519", _c("ED25519", usage="sig"))
_n(r"ed448", _c("ED448", usage="sig"))
_n(r"x25519|curve25519|curve25519-sha256(@libssh\.org)?", _c("X25519", usage="kem"))
_n(r"x448|curve448", _c("X448", usage="kem"))
_n(r"p-?(192|224|256|384|521)|prime(192|256)v1|secp\d+[rk]1|nistp\d+",
   lambda m: [(_curve_id(m.group(0)), None)])
_n(r"brainpoolp(\d+)(r1|t1)", lambda m: [(f"BRAINPOOLP{m.group(1)}{m.group(2).upper()}", None)])
_n(r"elgamal", _c("ELGAMAL"))

# --- padding
_n(r"pkcs1(padding|_padding|v1_?5)?|rsa_pkcs1_padding", _c("PAD_PKCS1V15"))
_n(r"oaep(with)?sha-?(256|384|512)andmgf1padding", _c("PAD_OAEP"))
_n(r"oaep(with)?sha-?1andmgf1padding|oaeppadding", _c("PAD_OAEP_SHA1"))

# --- protocolos
_n(r"sslv2(_method)?", _c("SSLV2"))
_n(r"sslv3(_method)?|ssl3(\.0)?", _c("SSLV3"))
_n(r"tlsv?1(\.0)?|tlsv1_method|tls1_0|tlsv1_0", _c("TLS10"))
_n(r"tlsv?1\.1|tlsv1_1(_method)?|tls1_1", _c("TLS11"))
_n(r"tlsv?1\.2|tlsv1_2|tls1_2", _c("TLS12"))
_n(r"tlsv?1\.3|tlsv1_3|tls1_3", _c("TLS13"))

# --- SSH
_n(r"diffie-hellman-group(1|14)-sha1|diffie-hellman-group-exchange-sha1", _c("SSH_DH_SHA1"))
_n(r"diffie-hellman-group(14|16|18)-sha(256|512)|diffie-hellman-group-exchange-sha256", _c("DH", usage="kem"))
_n(r"ssh-rsa", _c("SSH_RSA_SHA1"))
_n(r"rsa-sha2-(256|512)", _c("RSA", usage="sig"))
_n(r"ssh-dss", _c("DSA", usage="sig"))
_n(r"ecdsa-sha2-nistp(256|384|521)", _c("ECDSA", usage="sig"))
_n(r"ecdh-sha2-nistp(256|384|521)", _c("ECDH", usage="kem"))
_n(r"hmac-(md5|sha1)(-96)?(-etm@openssh\.com)?",
   lambda m: [("HMAC_MD5" if m.group(1) == "md5" else "HMAC_SHA1", None)])
_n(r"(aes(128|256)-gcm@openssh\.com)", lambda m: [(f"AES{m.group(2)}", None), ("GCM", None)])
_n(r"3des-cbc|arcfour(128|256)?", _c("3DES_168"))

WEAK_SUITE_RE = re.compile(r"(^|[-_])(RC4|DES|3DES|DES-CBC3|NULL|EXPORT|EXP|MD5|anon|ADH|AECDH)([-_]|$)", re.I)
# IANA (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) ou OpenSSL (ECDHE-RSA-AES128-GCM-SHA256)
SUITE_RE = re.compile(r"^(?:(?:TLS|SSL)_[A-Z0-9_]+_WITH_[A-Z0-9_]+|"
                      r"(?=[A-Z0-9-]*(?:AES|DES|RC4|NULL|CHACHA|CAMELLIA|SEED|IDEA))"
                      r"(?=[A-Z0-9-]*(?:SHA|MD5|GCM|POLY1305))[A-Z0-9]+(?:-[A-Z0-9]+)+)$")
AMBIGUOUS_SHORT = {"rsa", "ec", "dh", "dhe", "dsa", "des", "sha", "lms", "hss", "bf"}


@functools.lru_cache(maxsize=65536)
def match_name(tok: str) -> list[tuple[str, str | None]]:
    tok = tok.strip()
    if not tok or len(tok) > 80:
        return []
    for rx, fn in NAME_RULES:
        m = rx.match(tok)
        if m:
            return [(a, u) for a, u in fn(m) if a]
    if SUITE_RE.match(tok) and WEAK_SUITE_RE.search(tok):
        return [("WEAK_SUITE", None)]
    return []


def match_transformation(lit: str) -> list[tuple[str, str | None]]:
    """JCA: 'ALG/MODE/PADDING'."""
    parts = lit.split("/")
    if len(parts) != 3:
        return []
    alg, mode, pad = (p.strip() for p in parts)
    res = match_name(alg)
    if not res:
        return []
    is_rsa = alg.upper().startswith("RSA")
    if is_rsa:
        res = [("RSA", "kem")]
        p = pad.lower()
        if p == "nopadding":
            res.append(("PAD_NONE_RSA", None))
        elif "oaep" in p:
            res.append(("PAD_OAEP" if re.search(r"sha-?(256|384|512)", p) else "PAD_OAEP_SHA1", None))
        elif "pkcs1" in p:
            res.append(("PAD_PKCS1V15", None))
    else:
        md = _mode(mode)
        if md:
            res.append((md, None))
    return res


def literal_hits(lits: list[tuple[int, str]]) -> list[Hit]:
    hits: list[Hit] = []
    for off, val in lits:
        v = val.strip()
        if not v or len(v) > 400:
            continue
        found = match_transformation(v) if v.count("/") == 2 and " " not in v else []
        if not found:
            found = match_name(v)
        if not found and " " not in v and re.search(r"[:,]", v):
            # listas de grupos/suites: "X25519MLKEM768:X25519", "ECDHE-RSA-AES128-GCM-SHA256:..."
            for t in re.split(r"[:,]", v):
                if t.startswith(("!", "-", "+")):
                    continue  # exclusão em listas OpenSSL
                found += match_name(t)
        conf = "medium" if v.lower() in AMBIGUOUS_SHORT else "high"
        for a, u in found:
            hits.append(Hit(a, off, u, "literal", conf))
    return hits


# =============================================================== Padrões de API
API_RULES: list[tuple[set, re.Pattern, object]] = []


def _needles(pattern: str) -> tuple | None:
    """Extrai, de cada alternativa de topo, um literal obrigatório (>=3 chars) para pré-filtro."""
    alts, depth, cur = [], 0, ""
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            cur += pattern[i:i + 2]
            i += 2
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "|" and depth == 0:
            alts.append(cur)
            cur = ""
        else:
            cur += ch
        i += 1
    alts.append(cur)
    out = []
    for a in alts:
        a = re.sub(r"^(\\b|\\s\*|\\\")+", "", a)
        m = re.match(r"((?:[A-Za-z0-9_\"/=:]|\\\.)+)", a)
        lit = m.group(1).replace("\\.", ".") if m else ""
        if len(lit) < 3:
            return None
        out.append(lit)
    return tuple(out)


def _api(langs, pattern, fn, flags=0):
    API_RULES.append((set(langs.split()), re.compile(pattern, flags), fn, _needles(pattern)))


def _bits(alg_fn):
    return lambda m: [(alg_fn(int(m.group(1))), None)]


# ---- Python
_api("py", r"\bhashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_224|sha3_256|sha3_384|sha3_512|shake_128|shake_256)\b",
     lambda m: [(_hash_id(m.group(1).replace("_", "")), None)])
_api("py", r"\bhashes\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512|SHAKE128|SHAKE256)\s*\(",
     lambda m: [(_hash_id(m.group(1).replace("_", "")), None)])
_api("py", r"\brsa\.generate_private_key\((?:[^()]|\([^()]*\))*?key_size\s*=\s*(\d+)", _bits(kb.rsa_from_bits))
_api("py", r"\bRSA\.generate\(\s*(\d+)", _bits(kb.rsa_from_bits))
_api("py", r"\bdsa\.generate_private_key\b|\bfrom\s+Crypto\.PublicKey\s+import\s+DSA\b", lambda m: [("DSA", "sig")])
_api("py", r"\bdh\.generate_parameters\((?:[^()]|\([^()]*\))*?key_size\s*=\s*(\d+)", _bits(kb.dh_from_bits))
_api("py", r"\bec\.(SECP\d+[RK]1|BrainpoolP\d+R1)\s*\(", lambda m: [(m.group(1).upper(), None)])
_api("py", r"\bec\.ECDH\s*\(", lambda m: [("ECDH", "kem")])
_api("py", r"\bec\.ECDSA\s*\(", lambda m: [("ECDSA", "sig")])
_api("py", r"\b(ed25519|ed448)\.\w+PrivateKey\b", lambda m: [(m.group(1).upper(), "sig")])
_api("py", r"\b(x25519|x448)\.\w+PrivateKey\b", lambda m: [(m.group(1).upper(), "kem")])
_api("py", r"\bpadding\.PKCS1v15\s*\(|\bPKCS1_v1_5\b", lambda m: [("PAD_PKCS1V15", None)])
_api("py", r"\bpadding\.OAEP\s*\(|\bPKCS1_OAEP\b", lambda m: [("PAD_OAEP", None)])
_api("py", r"\bpadding\.PSS\s*\(|\bpss\.new\b", lambda m: [("PAD_PSS", None)])
_api("py", r"\bmodes\.(ECB|CBC|CTR|GCM|OFB)\s*\(", lambda m: [(m.group(1), None)])
_api("py", r"\bAES\.MODE_(ECB|CBC|CTR|GCM|OFB)\b", lambda m: [(m.group(1), None)])
_api("py", r"\balgorithms\.(TripleDES|ARC4|Blowfish|IDEA|CAST5|SEED)\s*\(",
     lambda m: [({"TripleDES": "3DES_168", "ARC4": "RC4"}.get(m.group(1), "BLOWFISH"), None)])
_api("py", r"\balgorithms\.AES(128|256)?\s*\(", lambda m: [(f"AES{m.group(1) or ''}", None)])
_api("py", r"\bfrom\s+Crypto(?:dome)?\.Cipher\s+import\s+([\w, ]+)",
     lambda m: [({"DES": "DES", "DES3": "3DES_168", "ARC4": "RC4", "ARC2": "RC2", "Blowfish": "BLOWFISH",
                  "ChaCha20_Poly1305": "CHACHA20"}.get(x.strip()), None) for x in m.group(1).split(",")])
_api("py", r"\bfrom\s+Crypto(?:dome)?\.Hash\s+import\s+([\w, ]+)",
     lambda m: [(_hash_id(x.strip()), None) for x in m.group(1).split(",")])
_api("py", r"\bChaCha20Poly1305\b", lambda m: [("CHACHA20", None)])
_api("py", r"\bssl\.PROTOCOL_(SSLv2|SSLv3|TLSv1|TLSv1_1|TLSv1_2)\b",
     lambda m: [({"SSLv2": "SSLV2", "SSLv3": "SSLV3", "TLSv1": "TLS10", "TLSv1_1": "TLS11", "TLSv1_2": "TLS12"}[m.group(1)], None)])
_api("py", r"\bTLSVersion\.(TLSv1|TLSv1_1|TLSv1_2|TLSv1_3|SSLv3)\b",
     lambda m: [({"TLSv1": "TLS10", "TLSv1_1": "TLS11", "TLSv1_2": "TLS12", "TLSv1_3": "TLS13", "SSLv3": "SSLV3"}[m.group(1)], None)])
_api("py", r"verify\s*=\s*False\b|ssl\._create_unverified_context\b|verify_mode\s*=\s*(?:ssl\.)?CERT_NONE|cert_reqs\s*=\s*(?:ssl\.)?CERT_NONE",
     lambda m: [("TLS_NO_VERIFY", None)])
_api("py", r"\balgorithms\s*=\s*\[?\s*['\"]none['\"]", lambda m: [("JWT_NONE", None)])

# ---- Java / Kotlin
_api("java", r"\bCipher\.getInstance\(\s*\"(AES|DES|DESede|Blowfish)\"\s*[,)]", lambda m: [("ECB", None)])
_api("java", r"KeyPairGenerator\.getInstance\(\s*\"(RSA|DSA|DH|DiffieHellman)\"[\s\S]{0,400}?\.initialize\(\s*(\d{3,5})",
     lambda m: [(kb.rsa_from_bits(int(m.group(2))) if m.group(1) == "RSA" else
                 ("DSA" if m.group(1) == "DSA" else kb.dh_from_bits(int(m.group(2)))), None)])
_api("java", r"\bnew\s+ECGenParameterSpec\(\s*\"([\w-]+)\"", lambda m: [(a, None) for a, _ in match_name(m.group(1))])
_api("java", r"\bNamedParameterSpec\.(ML_KEM_\d+|ML_DSA_\d+|X25519|ED25519|X448|ED448)\b",
     lambda m: [(m.group(1).upper(), None)])
_api("java", r"\b(MLKEM|MLDSA|SLHDSA)ParameterSpec\.(\w+)", lambda m: [(a, u) for a, u in match_name(m.group(2).replace("_", "-"))])
_api("java", r"\bTrustAllCerts|\bX509TrustManager\s*\(\s*\)\s*\{[\s\S]{0,300}checkServerTrusted\([^)]*\)\s*\{\s*\}",
     lambda m: [("TLS_NO_VERIFY", None)])

# ---- C# / .NET
_api("cs", r"\b(MD5|SHA1|DES|TripleDES|RC2)(\.Create\(|CryptoServiceProvider\b|Managed\b)",
     lambda m: [({"MD5": "MD5", "SHA1": "SHA1", "DES": "DES", "TripleDES": "3DES_168", "RC2": "RC2"}[m.group(1)], None)])
_api("cs", r"\b(SHA256|SHA384|SHA512|Aes)\.Create\(", lambda m: [({"Aes": "AES"}.get(m.group(1), m.group(1)), None)])
_api("cs", r"\bnew\s+RSACryptoServiceProvider\(\s*(\d+)|\bRSA\.Create\(\s*(\d+)",
     lambda m: [(kb.rsa_from_bits(int(m.group(1) or m.group(2))), None)])
_api("cs", r"\bCipherMode\.(ECB|CBC|CTS|OFB)\b", lambda m: [({"CTS": "CBC"}.get(m.group(1), m.group(1)), None)])
_api("cs", r"\bRSAEncryptionPadding\.Pkcs1\b", lambda m: [("PAD_PKCS1V15", None)])
_api("cs", r"\bECCurve\.NamedCurves\.(nistP256|nistP384|nistP521|brainpoolP256r1)",
     lambda m: [({"nistP256": "SECP256R1", "nistP384": "SECP384R1", "nistP521": "SECP521R1"}.get(m.group(1), "BRAINPOOLP256R1"), None)])
_api("cs", r"\bECDiffieHellman\.Create\b", lambda m: [("ECDH", "kem")])
_api("cs", r"\bECDsa\.Create\b", lambda m: [("ECDSA", "sig")])
_api("cs", r"\bMLKem(Algorithm\.MLKem(512|768|1024))?\b", lambda m: [(f"ML_KEM_{m.group(2)}" if m.group(2) else "ML_KEM", "kem")])
_api("cs", r"\bMLDsa(Algorithm\.MLDsa(44|65|87))?\b", lambda m: [(f"ML_DSA_{m.group(2)}" if m.group(2) else "ML_DSA", "sig")])
_api("cs", r"\bSlhDsa\b", lambda m: [("SLH_DSA", "sig")])
_api("cs", r"\bSslProtocols\.(Ssl2|Ssl3|Tls|Tls11|Tls12|Tls13)\b",
     lambda m: [({"Ssl2": "SSLV2", "Ssl3": "SSLV3", "Tls": "TLS10", "Tls11": "TLS11", "Tls12": "TLS12", "Tls13": "TLS13"}[m.group(1)], None)])
_api("cs", r"ServerCertificateValidationCallback\s*=\s*[^;]*=>\s*true", lambda m: [("TLS_NO_VERIFY", None)])

# ---- Go
_api("go", r"\"crypto/(md5|sha1|des|rc4|dsa)\"",
     lambda m: [({"md5": "MD5", "sha1": "SHA1", "des": "DES", "rc4": "RC4", "dsa": "DSA"}[m.group(1)], None)])
_api("go", r"\"crypto/mlkem\"|\bmlkem\.GenerateKey(768|1024)\b",
     lambda m: [(f"ML_KEM_{m.group(1)}" if m.lastindex and m.group(1) else "ML_KEM", "kem")])
_api("go", r"\brsa\.GenerateKey\(\s*[^,]+,\s*(\d+)\s*\)", _bits(kb.rsa_from_bits))
_api("go", r"\belliptic\.P(224|256|384|521)\(\)|\becdh\.P(256|384|521)\(\)",
     lambda m: [(f"SECP{m.group(1) or m.group(2)}R1", None)])
_api("go", r"\becdh\.X25519\(\)", lambda m: [("X25519", "kem")])
_api("go", r"\bed25519\.(GenerateKey|Sign)\b", lambda m: [("ED25519", "sig")])
_api("go", r"\becdsa\.(GenerateKey|Sign|SignASN1)\b", lambda m: [("ECDSA", "sig")])
_api("go", r"\bdes\.NewTripleDESCipher\b", lambda m: [("3DES_168", None)])
_api("go", r"\bcipher\.NewGCM\b", lambda m: [("GCM", None)])
_api("go", r"\bcipher\.NewCBC(En|De)crypter\b", lambda m: [("CBC", None)])
_api("go", r"\btls\.(VersionSSL30|VersionTLS10|VersionTLS11|VersionTLS12|VersionTLS13)\b",
     lambda m: [({"VersionSSL30": "SSLV3", "VersionTLS10": "TLS10", "VersionTLS11": "TLS11",
                  "VersionTLS12": "TLS12", "VersionTLS13": "TLS13"}[m.group(1)], None)])
_api("go", r"\btls\.(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768Draft00)\b",
     lambda m: [(a, u) for a, u in match_name(m.group(1))])
_api("go", r"\bInsecureSkipVerify\s*:\s*true", lambda m: [("TLS_NO_VERIFY", None)])

# ---- JavaScript / TypeScript
_api("js", r"generateKeyPair(?:Sync)?\(\s*['\"]rsa(?:-pss)?['\"]\s*,\s*\{[^}]*?modulusLength\s*:\s*(\d+)", _bits(kb.rsa_from_bits))
_api("js", r"\brejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", lambda m: [("TLS_NO_VERIFY", None)])
_api("js", r"\balgorithms\s*:\s*\[\s*['\"]none['\"]", lambda m: [("JWT_NONE", None)])

# ---- C / C++ (OpenSSL, mbedTLS, libsodium)
_api("c", r"\bMD5(_Init|_Update|_Final)?\s*\(|\bEVP_md5\s*\(", lambda m: [("MD5", None)])
_api("c", r"\bSHA1(_Init|_Update|_Final)?\s*\(|\bEVP_sha1\s*\(", lambda m: [("SHA1", None)])
_api("c", r"\bEVP_(sha224|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512|shake128|shake256)\s*\(",
     lambda m: [(_hash_id(m.group(1).replace("_", "")), None)])
_api("c", r"\bEVP_des_ede3_(\w+)\s*\(|\bDES_ede3_\w+\s*\(", lambda m: [("3DES_168", None)])
_api("c", r"\bEVP_des_ede_(\w+)\s*\(", lambda m: [("3DES_112", None)])
_api("c", r"\bEVP_des_(ecb|cbc|cfb|ofb)\s*\(|\bDES_(ecb|ncbc)_encrypt\s*\(",
     lambda m: [("DES", None)] + ([("ECB", None)] if "ecb" in m.group(0) else []))
_api("c", r"\bEVP_rc4\w*\s*\(|\bRC4\s*\(", lambda m: [("RC4", None)])
_api("c", r"\bEVP_bf_\w+\s*\(", lambda m: [("BLOWFISH", None)])
_api("c", r"\bEVP_aes_(128|192|256)_(ecb|cbc|ctr|gcm|ofb|wrap|wrap_pad|ccm|xts)\s*\(",
     lambda m: [(f"AES{m.group(1)}", None)] + ([(_mode(m.group(2).replace("_", "-")), None)] if _mode(m.group(2).replace("_", "-")) else []))
_api("c", r"\bEVP_chacha20_poly1305\s*\(|crypto_aead_chacha20poly1305", lambda m: [("CHACHA20", None)])
_api("c", r"\bRSA_generate_key_ex\(\s*[^,]+,\s*(\d+)|\bRSA_generate_key\(\s*(\d+)|\bEVP_RSA_gen\(\s*(\d+)|"
          r"\bEVP_PKEY_CTX_set_rsa_keygen_bits\(\s*[^,]+,\s*(\d+)",
     lambda m: [(kb.rsa_from_bits(int(next(g for g in m.groups() if g))), None)])
_api("c", r"\bRSA_(PKCS1|NO|PKCS1_OAEP|PKCS1_PSS|X931)_PADDING\b",
     lambda m: [({"PKCS1": "PAD_PKCS1V15", "NO": "PAD_NONE_RSA", "PKCS1_OAEP": "PAD_OAEP",
                  "PKCS1_PSS": "PAD_PSS", "X931": "PAD_X931"}[m.group(1)], None)])
_api("c", r"\bNID_(X9_62_prime256v1|secp384r1|secp521r1|secp256k1|secp224r1|X9_62_prime192v1|X25519|X448|ED25519|ED448|brainpoolP\d+r1)\b",
     lambda m: [(a, u) for a, u in match_name(m.group(1).replace("X9_62_", ""))])
_api("c", r"\bEVP_PKEY_(X25519|X448|ED25519|ED448|DH|DSA|EC)\b",
     lambda m: [({"EC": "ECC", "DH": "DH", "DSA": "DSA"}.get(m.group(1), m.group(1)),
                 {"X25519": "kem", "X448": "kem", "DH": "kem", "ED25519": "sig", "ED448": "sig", "DSA": "sig"}.get(m.group(1)))])
_api("c", r"\b(ECDSA_do_sign|ECDSA_sign)\b", lambda m: [("ECDSA", "sig")])
_api("c", r"\bECDH_compute_key\b|\bEVP_PKEY_derive\b", lambda m: [("ECDH", "kem")])
_api("c", r"\b(SSLv2_method|SSLv3_method|TLSv1_method|TLSv1_1_method|SSL3_VERSION|TLS1_VERSION|TLS1_1_VERSION|TLS1_2_VERSION|TLS1_3_VERSION)\b",
     lambda m: [({"SSLv2_method": "SSLV2", "SSLv3_method": "SSLV3", "SSL3_VERSION": "SSLV3", "TLSv1_method": "TLS10",
                  "TLS1_VERSION": "TLS10", "TLSv1_1_method": "TLS11", "TLS1_1_VERSION": "TLS11",
                  "TLS1_2_VERSION": "TLS12", "TLS1_3_VERSION": "TLS13"}[m.group(1)], None)])
_api("c", r"\bSSL_CTX_set_verify\s*\([^,]+,\s*SSL_VERIFY_NONE", lambda m: [("TLS_NO_VERIFY", None)])
_api("c", r"\bOQS_KEM_alg_(ml_kem|kyber)_(512|768|1024)\b",
     lambda m: [(f"ML_KEM_{m.group(2)}" if m.group(1) == "ml_kem" else "KYBER_PRE", "kem")])
_api("c", r"\bOQS_SIG_alg_ml_dsa_(44|65|87)\b", lambda m: [(f"ML_DSA_{m.group(1)}", "sig")])


def api_hits(code: str, lang: str) -> list[Hit]:
    hits: list[Hit] = []
    for langs, rx, fn, needles in API_RULES:
        if lang not in langs:
            continue
        if needles and not any(n in code for n in needles):
            continue
        for m in rx.finditer(code):
            for a, u in fn(m):
                if a:
                    hits.append(Hit(a, m.start(), u, "api"))
    return hits


# =============================================================== Configuração
CONFIG_KEY_RE = re.compile(
    r"(ssl|tls|cipher|kex|algorithm|hash|digest|curve|group|protocol|signature|sigalg|jwt|\balg\b|"
    r"\bmac(s)?\b|encrypt|keytype|key_type|hostkey|keysize|key_size|pubkey)", re.I)
TOKEN_RE = re.compile(r"[A-Za-z0-9@.+/_-]+")


def config_hits(text: str) -> list[Hit]:
    hits: list[Hit] = []
    off = 0
    for line in text.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped.startswith(("#", ";", "//")) or not CONFIG_KEY_RE.search(line):
            off += len(line)
            continue
        # chave = valor : só os valores
        m = re.match(r"\s*[\"']?[\w.\-\[\]]+[\"']?\s*[:=]?\s*", line)
        start = m.end() if m else 0
        for t in TOKEN_RE.finditer(line, start):
            tok = t.group(0).strip(".,")
            if tok.startswith(("!", "-")):
                continue
            for sub in re.split(r"[:]", tok):
                for a, u in match_name(sub):
                    hits.append(Hit(a, off + t.start(), u, "config", "medium"))
        off += len(line)
    return hits


# =============================================================== PEM / OIDs
def _oid_der(oid: str) -> bytes:
    parts = [int(x) for x in oid.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(enc))
    return bytes([0x06, len(body)]) + bytes(body)


OIDS = {
    "1.2.840.113549.1.1.1": ("RSA", None), "1.2.840.113549.1.1.4": ("MD5", None),
    "1.2.840.113549.1.1.5": ("SHA1", None), "1.2.840.113549.1.1.11": ("SHA256", None),
    "1.2.840.113549.1.1.12": ("SHA384", None), "1.2.840.113549.1.1.13": ("SHA512", None),
    "1.2.840.113549.1.1.10": ("PAD_PSS", None), "1.2.840.10045.4.1": ("SHA1", None),
    "1.2.840.10045.2.1": ("ECC", None), "1.2.840.10045.3.1.7": ("SECP256R1", None),
    "1.3.132.0.34": ("SECP384R1", None), "1.3.132.0.35": ("SECP521R1", None),
    "1.3.132.0.10": ("SECP256K1", None), "1.2.840.10045.4.3.2": ("ECDSA", "sig"),
    "1.2.840.10045.4.3.3": ("ECDSA", "sig"), "1.3.101.112": ("ED25519", "sig"),
    "1.3.101.113": ("ED448", "sig"), "1.3.101.110": ("X25519", "kem"),
    "1.2.840.10040.4.1": ("DSA", "sig"),
    "2.16.840.1.101.3.4.3.17": ("ML_DSA_44", "sig"), "2.16.840.1.101.3.4.3.18": ("ML_DSA_65", "sig"),
    "2.16.840.1.101.3.4.3.19": ("ML_DSA_87", "sig"),
    "2.16.840.1.101.3.4.4.1": ("ML_KEM_512", "kem"), "2.16.840.1.101.3.4.4.2": ("ML_KEM_768", "kem"),
    "2.16.840.1.101.3.4.4.3": ("ML_KEM_1024", "kem"),
    **{f"2.16.840.1.101.3.4.3.{20 + i}": (f"SLH_DSA_{h}_{s}", "sig") for i, (h, s) in enumerate(
        [("SHA2", "128S"), ("SHA2", "128F"), ("SHA2", "192S"), ("SHA2", "192F"), ("SHA2", "256S"), ("SHA2", "256F"),
         ("SHAKE", "128S"), ("SHAKE", "128F"), ("SHAKE", "192S"), ("SHAKE", "192F"), ("SHAKE", "256S"), ("SHAKE", "256F")])},
}
OID_BYTES = {_oid_der(o): v for o, v in OIDS.items()}
PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\s*([A-Za-z0-9+/=\s]+?)-----END \1-----")


TRUST_STORE_MIN_CERTS = 5


def pem_hits(text: str) -> list[Hit]:
    hits: list[Hit] = []
    # bundles de CAs (ex.: certifi/cacert.pem) são repositório de confiança, não escolha do projeto
    if text.count("-----BEGIN CERTIFICATE-----") > TRUST_STORE_MIN_CERTS:
        return hits
    for m in PEM_RE.finditer(text):
        label = m.group(1)
        if "PRIVATE KEY" in label and "ENCRYPTED" not in label:
            hits.append(Hit("PRIVATE_KEY", m.start(), None, "pem"))
        try:
            der = base64.b64decode(re.sub(r"\s+", "", m.group(2)), validate=False)
        except Exception:
            continue
        seen = set()
        for ob, (a, u) in OID_BYTES.items():
            if ob in der and a not in seen:
                seen.add(a)
                if a == "RSA":
                    bits = _rsa_modulus_bits(der)
                    if bits:
                        a = kb.rsa_from_bits(bits)
                hits.append(Hit(a, m.start(), u, f"pem:{label.lower()}"))
    return hits


def _rsa_modulus_bits(der: bytes) -> int | None:
    """Heurística: maior INTEGER DER começando com 0x02 0x82 (2 bytes de tamanho)."""
    best = 0
    i = 0
    while True:
        i = der.find(b"\x02\x82", i)
        if i < 0:
            break
        ln = int.from_bytes(der[i + 2:i + 4], "big")
        val = der[i + 4:i + 4 + ln]
        if val and val[0] == 0:
            val = val[1:]
        if len(val) * 8 > best and len(val) >= 64:
            best = len(val) * 8
        i += 2
    if best in range(1000, 16385):
        return min((512, 1024, 2048, 3072, 4096, 8192), key=lambda b: abs(b - best))
    return None
