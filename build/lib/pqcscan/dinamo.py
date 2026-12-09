"""Detector específico do SDK do HSM Dinamo (dinamo.h e wrappers Java/.NET/Python).

Por que um detector dedicado:
  * Os identificadores ALG_* compartilham valores numéricos entre namespaces
    (ALG_SHA1 == 2 == ALG_3DES_112). Literais numéricos só podem ser resolvidos
    pelo *contexto da chamada*: DGenerateKey(..., nAlgId) => namespace de chaves;
    DCreateHash(hSession, nAlgId, ...) => namespace de hash/HMAC/CMAC.
  * Funções revelam o esquema mesmo sem constante: DGenEcdhKey => ECDH,
    DKemEncaps => ML-KEM, DEFT* => domínio de pagamentos (TDES legado).
  * `coverage()` compara um dinamo.h novo do fabricante com a base de regras e
    aponta algoritmos ainda não classificados (mantém a ferramenta atualizada).
"""
from __future__ import annotations

import re

from .rules import Hit

# ------------------------------------------------------------ símbolo -> algoritmo
SYMBOLS: dict[str, tuple[str, str | None]] = {
    # hash (DCreateHash)
    "ALG_MD5": ("MD5", None), "ALG_SHA1": ("SHA1", None), "ALG_SSL_SHA1_MD5": ("SSL_SHA1_MD5", None),
    "ALG_SHA2_224": ("SHA224", None), "ALG_SHA2_256": ("SHA256", None),
    "ALG_SHA2_384": ("SHA384", None), "ALG_SHA2_512": ("SHA512", None),
    "ALG_SHA3_224": ("SHA3_224", None), "ALG_SHA3_256": ("SHA3_256", None),
    "ALG_SHA3_384": ("SHA3_384", None), "ALG_SHA3_512": ("SHA3_512", None),
    # MAC
    "ALG_HMAC_MD5": ("HMAC_MD5", None), "ALG_HMAC_SHA1": ("HMAC_SHA1", None),
    "ALG_HMAC_SHA2_224": ("HMAC_SHA224", None), "ALG_HMAC_SHA2_256": ("HMAC_SHA256", None),
    "ALG_HMAC_SHA2_384": ("HMAC_SHA384", None), "ALG_HMAC_SHA2_512": ("HMAC_SHA512", None),
    "ALG_HMAC_SHA3_224": ("HMAC_SHA224", None), "ALG_HMAC_SHA3_256": ("HMAC_SHA3", None),
    "ALG_HMAC_SHA3_384": ("HMAC_SHA3", None), "ALG_HMAC_SHA3_512": ("HMAC_SHA3", None),
    "ALG_CMAC_AES": ("CMAC_AES", None), "ALG_CMAC_DES": ("CMAC_DES", None),
    # simétricos
    "ALG_DES": ("DES", None), "ALG_3DES_112": ("3DES_112", None), "ALG_3DES_168": ("3DES_168", None),
    "ALG_DESX": ("DESX", None), "ALG_ARC4": ("RC4", None), "ALG_ARC5": ("RC2", None),
    "ALG_AES_128": ("AES128", None), "ALG_AES_192": ("AES192", None), "ALG_AES_256": ("AES256", None),
    # RSA
    **{f"ALG_RSA_{b}": (f"RSA{b}", None) for b in
       (512, 1024, 1152, 1408, 1536, 1976, 1984, 2048, 2304, 2560, 2816, 3072, 4096, 8192)},
    "ALG_DSA_2048": ("DSA2048", "sig"), "ALG_DSA_3072": ("DSA3072", "sig"),
    "ALG_DH_RFC5114_2048": ("DH_RFC5114_2048", "kem"),
    "ALG_DH_RFC7919_2048": ("DH_FFDHE2048", "kem"), "ALG_DH_RFC7919_3072": ("DH_FFDHE3072", "kem"),
    "ALG_ECX_ED25519": ("ED25519", "sig"), "ALG_ECX_ED448": ("ED448", "sig"),
    "ALG_ECX_X25519": ("X25519", "kem"), "ALG_ECX_X448": ("X448", "kem"),
    # curvas
    **{f"ALG_ECC_{c}": (c, None) for c in
       ("SECP112R1", "SECP112R2", "SECP128R1", "SECP128R2", "SECP160K1", "SECP160R1", "SECP160R2",
        "SECP192K1", "SECP192R1", "SECP224K1", "SECP224R1", "SECP256K1", "SECP256R1",
        "SECP384R1", "SECP521R1")},
    "ALG_ECC_X9_62_PRIME192V1": ("SECP192R1", None), "ALG_ECC_X9_62_PRIME192V2": ("PRIME192V2", None),
    "ALG_ECC_X9_62_PRIME192V3": ("PRIME192V3", None), "ALG_ECC_X9_62_PRIME239V1": ("PRIME239V1", None),
    "ALG_ECC_X9_62_PRIME239V2": ("PRIME239V2", None), "ALG_ECC_X9_62_PRIME239V3": ("PRIME239V3", None),
    "ALG_ECC_X9_62_PRIME256V1": ("SECP256R1", None),
    **{f"ALG_ECC_BRAINPOOL_P{s}{t}": (f"BRAINPOOLP{s}{t}", None)
       for s in (160, 192, 224, 256, 320, 384, 512) for t in ("R1", "T1")},
    # blockchain
    "ALG_BLKC_BTC_MINI_KEY": ("SECP256K1", "sig"), "ALG_BLKC_BIP32_SXPRIV": ("SECP256K1", "sig"),
    "ALG_BLKC_BIP39_SXPRIV": ("SECP256K1", "sig"), "ALG_BLKC_BIP32_XPRIV": ("SECP256K1", "sig"),
    "ALG_BLKC_BIP32_ED25519_XPRIV": ("ED25519", "sig"), "ALG_BLKC_BIP32_P256_XPRIV": ("SECP256R1", "sig"),
    "ALG_ALT_BN128": ("ALT_BN128", "sig"),
    # PQC
    "ALG_ML_DSA_44": ("ML_DSA_44", "sig"), "ALG_ML_DSA_65": ("ML_DSA_65", "sig"),
    "ALG_ML_DSA_87": ("ML_DSA_87", "sig"),
    "ALG_ML_KEM_512": ("ML_KEM_512", "kem"), "ALG_ML_KEM_768": ("ML_KEM_768", "kem"),
    "ALG_ML_KEM_1024": ("ML_KEM_1024", "kem"),
    **{f"ALG_SLH_DSA_{h}_{s}{v}": (f"SLH_DSA_{h}_{s}{v}", "sig")
       for h in ("SHA2", "SHAKE") for s in (128, 192, 256) for v in ("S", "F")},
    # blobs de chave pública que indicam o tipo
    "ALG_OBJ_PUBKEY_RSA_BLOB": ("RSA", None), "ALG_OBJ_PUBKEY_SPKI_RSA_BLOB": ("RSA", None),
    "ALG_OBJ_PUBKEY_ECC_BLOB": ("ECC", None), "ALG_OBJ_PUBKEY_ECC_Ed_BLOB": ("ED25519", "sig"),
    "ALG_OBJ_PUBKEY_ECC_X_BLOB": ("X25519", "kem"), "ALG_OBJ_PUBKEY_DSA_BLOB": ("DSA", "sig"),
    "ALG_OBJ_PUBKEY_DH_BLOB": ("DH", "kem"), "ALG_OBJ_PUBKEY_ML_DSA_BLOB": ("ML_DSA", "sig"),
    "ALG_OBJ_PUBKEY_ML_KEM_BLOB": ("ML_KEM", "kem"), "ALG_OBJ_PUBKEY_SLH_DSA_BLOB": ("SLH_DSA", "sig"),
    # modos e paddings (só em arquivos que usam o SDK)
    "MODE_ECB": ("ECB", None), "MODE_CBC": ("CBC", None), "MODE_CTR": ("CTR", None),
    "MODE_OFB": ("OFB", None), "MODE_GCM": ("GCM", None), "MODE_KW": ("KW", None), "MODE_KWP": ("KW", None),
    "D_NO_RSA_PADDING": ("PAD_NONE_RSA", None), "D_PKCS1_PADDING": ("PAD_PKCS1V15", None),
    "D_OAEP_PADDING": ("PAD_OAEP_SHA1", None), "D_OAEP_SHA1_PADDING": ("PAD_OAEP_SHA1", None),
    "D_OAEP_SHA2_256_PADDING": ("PAD_OAEP", None), "D_PSS_PADDING": ("PAD_PSS", None),
    "D_PSS_SALT_LEN_MD_PADDING": ("PAD_PSS", None), "D_X931_PADDING": ("PAD_X931", None),
    "D_ZERO_PADDING": ("PAD_ZERO", None),
}
# símbolos genéricos demais: só valem com marcador do SDK no arquivo
GENERIC = {s for s in SYMBOLS if s.startswith(("MODE_", "D_"))}

# Símbolos *_PUB e *_C14N* são derivados.
C14N_RE = re.compile(r"^ALG_(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)_(Incl|Excl)C14N(WithComments)?$")
C14N_HASH = {"MD5": "MD5", "SHA1": "SHA1", "SHA224": "SHA224", "SHA256": "SHA256",
             "SHA384": "SHA384", "SHA512": "SHA512"}
NON_CRYPTO = re.compile(r"^ALG_(OBJ(_\w+)?|IDENTITY_FUNC|PKCS11_MAP|\w+_LEN)$")


def resolve(sym: str) -> tuple[str, str | None] | None:
    if sym.endswith("_PUB"):
        sym = sym[:-4]
    if sym in SYMBOLS:
        return SYMBOLS[sym]
    m = C14N_RE.match(sym)
    if m:
        return (C14N_HASH[m.group(1)], None)
    return None


# Valores numéricos por namespace (extraídos de dinamo.h)
KEY_NS = {1: "ALG_DES", 2: "ALG_3DES_112", 3: "ALG_3DES_168", 91: "ALG_DESX", 7: "ALG_AES_128",
          8: "ALG_AES_192", 9: "ALG_AES_256", 10: "ALG_ARC4", 89: "ALG_ARC5", 4: "ALG_RSA_512",
          5: "ALG_RSA_1024", 6: "ALG_RSA_2048", 11: "ALG_RSA_4096", 121: "ALG_RSA_1152",
          122: "ALG_RSA_1408", 131: "ALG_RSA_1536", 130: "ALG_RSA_1976", 123: "ALG_RSA_1984",
          124: "ALG_RSA_8192", 126: "ALG_RSA_2304", 127: "ALG_RSA_2560", 128: "ALG_RSA_2816",
          129: "ALG_RSA_3072", 150: "ALG_DSA_2048", 151: "ALG_DSA_3072", 152: "ALG_DH_RFC5114_2048",
          153: "ALG_DH_RFC7919_2048", 154: "ALG_DH_RFC7919_3072", 201: "ALG_ECX_ED25519",
          202: "ALG_ECX_ED448", 203: "ALG_ECX_X25519", 204: "ALG_ECX_X448",
          **{v: f"ALG_ECC_{n}" for v, n in zip(range(18, 33), (
              "SECP112R1", "SECP112R2", "SECP128R1", "SECP128R2", "SECP160K1", "SECP160R1", "SECP160R2",
              "SECP192K1", "SECP192R1", "SECP224K1", "SECP224R1", "SECP256K1", "SECP256R1",
              "SECP384R1", "SECP521R1"))},
          500: "ALG_ML_DSA_44", 501: "ALG_ML_DSA_65", 502: "ALG_ML_DSA_87",
          503: "ALG_ML_KEM_512", 504: "ALG_ML_KEM_768", 505: "ALG_ML_KEM_1024",
          **{506 + i: f"ALG_SLH_DSA_{h}_{s}" for i, (h, s) in enumerate(
              [("SHA2", "128S"), ("SHAKE", "128S"), ("SHA2", "128F"), ("SHAKE", "128F"),
               ("SHA2", "192S"), ("SHAKE", "192S"), ("SHA2", "192F"), ("SHAKE", "192F"),
               ("SHA2", "256S"), ("SHAKE", "256S"), ("SHA2", "256F"), ("SHAKE", "256F")])},
          92: "ALG_HMAC_MD5", 93: "ALG_HMAC_SHA1", 94: "ALG_HMAC_SHA2_256", 95: "ALG_HMAC_SHA2_384",
          96: "ALG_HMAC_SHA2_512", 97: "ALG_HMAC_SHA2_224", 2771: "ALG_ALT_BN128",
          33: "ALG_ECC_X9_62_PRIME192V2", 34: "ALG_ECC_X9_62_PRIME192V3", 35: "ALG_ECC_X9_62_PRIME239V1",
          36: "ALG_ECC_X9_62_PRIME239V2", 37: "ALG_ECC_X9_62_PRIME239V3",
          **{38 + i: f"ALG_ECC_BRAINPOOL_P{s}{t}" for i, (s, t) in enumerate(
              (s, t) for s in (160, 192, 224, 256, 320, 384, 512) for t in ("R1", "T1"))}}
HASH_NS = {1: "ALG_MD5", 2: "ALG_SHA1", 3: "ALG_SSL_SHA1_MD5", 4: "ALG_SHA2_256", 5: "ALG_SHA2_384",
           6: "ALG_SHA2_512", 7: "ALG_SHA2_224", 8: "ALG_SHA3_224", 9: "ALG_SHA3_256",
           10: "ALG_SHA3_384", 11: "ALG_SHA3_512", 92: "ALG_HMAC_MD5", 93: "ALG_HMAC_SHA1",
           94: "ALG_HMAC_SHA2_256", 95: "ALG_HMAC_SHA2_384", 96: "ALG_HMAC_SHA2_512",
           97: "ALG_HMAC_SHA2_224", 250: "ALG_CMAC_AES", 251: "ALG_CMAC_DES"}

MARKER_RE = re.compile(r"dinamo\.h|\bHSESSIONCTX\b|\bD(OpenSession|Initialize|GenerateKey)\b|"
                       r"com\.dinamonetworks|br\.com\.trusted|TacNDJavaLib|Dinamo\.Hsm|import\s+dinamo|from\s+dinamo")
SYM_RE = re.compile(r"\b(ALG_[A-Z0-9_a-z]+|MODE_(?:ECB|CBC|CTR|OFB|GCM|KWP?)|D_[A-Z0-9_]*PADDING)\b")
DEFINE_RE = re.compile(r"^\s*#\s*define\s+\w+", re.M)

PREFILTER = ("ALG_", "MODE_", "_PADDING", "DGen", "DKem", "DEFT", "DCreateHash", "DPINBlock", "DMAC_")

FUNC_RULES = [
    (re.compile(r"\bDGenEcdhKey\s*\("), [("ECDH", "kem")]),
    (re.compile(r"\bDGenDhKey\s*\("), [("DH", "kem")]),
    (re.compile(r"\bDKemEncaps\s*\(|\bDKemDecaps\s*\("), [("ML_KEM", "kem")]),
    (re.compile(r"\bD(EFTExportTR31|EFTImportTR31|GenerateDUKPT|EFTExportZPK|GenerateEMV_PinBlock|PINBlockTranslate|"
                r"EFTMergeX9_24KeyParts|GenerateCVV|GeneratePVV|MAC_ISO9797_1_Met2)\s*\("), [("EFT_TDES", None)]),
]
GENKEY_RE = re.compile(r"\bDGenerateKey\s*\(\s*[^,()]+,\s*[^,()]+,\s*(\d+)\s*[,)]")
CREATEHASH_RE = re.compile(r"\bDCreateHash\s*\(\s*[^,()]+,\s*(\d+)\s*[,)]")


def hits(code: str) -> list[Hit]:
    """`code` já sem comentários."""
    out: list[Hit] = []
    if not any(k in code for k in PREFILTER):
        return out
    has_marker = bool(MARKER_RE.search(code))
    # linhas '#define X' de redefinição não são uso
    define_spans = [(m.start(), code.find("\n", m.start())) for m in DEFINE_RE.finditer(code)]

    def in_define(pos):
        return any(a <= pos < (b if b >= 0 else len(code)) for a, b in define_spans)

    for m in SYM_RE.finditer(code):
        sym = m.group(1)
        if sym in GENERIC and not has_marker:
            continue
        r = resolve(sym)
        if not r or in_define(m.start()):
            continue
        out.append(Hit(r[0], m.start(), r[1], "dinamo"))
    for rx, algs in FUNC_RULES:
        for m in rx.finditer(code):
            for a, u in algs:
                out.append(Hit(a, m.start(), u, "dinamo-api"))
    for rx, ns, fn in ((GENKEY_RE, KEY_NS, "DGenerateKey"), (CREATEHASH_RE, HASH_NS, "DCreateHash")):
        for m in rx.finditer(code):
            val = int(m.group(1))
            sym = ns.get(val)
            if not sym:
                continue
            r = resolve(sym)
            out.append(Hit(r[0], m.start(1), r[1], "dinamo-numeric", "medium",
                           ("PQC013", "MINOR", f"{fn}() com ID numérico {val} (= {sym}); use a constante "
                                                f"simbólica — valores colidem entre namespaces (ex.: 2 = "
                                                f"ALG_SHA1 = ALG_3DES_112).")))
    return out


def coverage(header_text: str) -> dict:
    """Compara um dinamo.h com a base de regras."""
    defined = re.findall(r"^\s*#\s*define\s+(ALG_\w+)\s+\(?\s*([0-9A-Fa-fx]+|ALG_\w+)", header_text, re.M)
    known, unknown, ignored = [], [], []
    for sym, _ in defined:
        if NON_CRYPTO.match(sym):
            ignored.append(sym)
        elif resolve(sym):
            known.append(sym)
        else:
            unknown.append(sym)
    pqc = [s for s in known if resolve(s)[0].startswith(("ML_", "SLH_"))]
    return {"total": len(defined), "classified": len(known), "unclassified": unknown,
            "ignored_non_crypto": len(ignored), "pqc_symbols": pqc}
