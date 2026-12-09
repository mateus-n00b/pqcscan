"""Base de conhecimento criptográfico.

Derivada principalmente do NIST IR 8547 (Transition to Post-Quantum Cryptography
Standards, out/2026), Tabelas 1-8, complementada por SP 800-131A r2, SP 800-186,
FIPS 186-5, FIPS 203/204/205 e SP 800-208.

Cada algoritmo tem:
  kind      : 'kem' (estabelecimento de chave), 'sig' (assinatura), 'cipher',
              'hash', 'mac', 'mode', 'padding', 'protocol', 'other'
  quantum   : 'vulnerable' (Shor), 'resistant' (PQC / simétrico), 'hybrid', None
  bits      : força clássica em bits (None = desconhecida)
  category  : categoria de segurança pós-quântica NIST (1..5, 0 = abaixo de 1)
  status    : 'broken'      -> quebrado / não aprovado / desautorizado hoje
              'legacy112'   -> 112 bits: desautorizado em 2030 (IR 8547 §4.1.3)
              'deprecated'  -> uso permitido com risco
              'acceptable'  -> aprovado
              'pending'     -> padrão em elaboração (HQC, FN-DSA)
              'prestandard' -> versão pré-padrão (Kyber/Dilithium de rodada)
              'nonstandard' -> forte, mas fora da lista NIST
  fix       : recomendação de melhoria
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Alg:
    id: str
    name: str
    kind: str
    quantum: str | None = None
    bits: int | None = None
    category: int | None = None
    status: str = "acceptable"
    fix: str = ""
    note: str = ""
    refs: tuple = field(default_factory=tuple)


ALGS: dict[str, Alg] = {}


def _a(id, name, kind, *args, **kw):
    ALGS[id] = Alg(id, name, kind, *args, **kw)


# ---------------------------------------------------------------- Hashes (Tab. 8)
FIX_HASH = "Use SHA-256/SHA-384/SHA-512 ou SHA3-256+ (SHA-384+ p/ categoria 4-5)."
_a("MD5", "MD5", "hash", "resistant", 0, 0, "broken", FIX_HASH,
   "Colisões práticas desde 2004; não aprovado pelo NIST.", ("RFC 6151",))
_a("SHA1", "SHA-1", "hash", "resistant", 80, 0, "broken", FIX_HASH,
   "Colisão <80 bits; depreciado e desautorizado em módulos FIPS após 2030.",
   ("NIST IR 8547 Tab.8 nota 4",))
_a("SHA224", "SHA-224", "hash", "resistant", 112, 0, "legacy112", FIX_HASH,
   "Colisão de 112 bits: desautorizado em 2030.", ("NIST IR 8547 §4.1.3",))
_a("SHA512_224", "SHA-512/224", "hash", "resistant", 112, 0, "legacy112", FIX_HASH)
_a("SHA256", "SHA-256", "hash", "resistant", 128, 2)
_a("SHA512_256", "SHA-512/256", "hash", "resistant", 128, 2)
_a("SHA384", "SHA-384", "hash", "resistant", 192, 4)
_a("SHA512", "SHA-512", "hash", "resistant", 256, 5)
_a("SHA3_224", "SHA3-224", "hash", "resistant", 112, 0, "legacy112", FIX_HASH)
_a("SHA3_256", "SHA3-256", "hash", "resistant", 128, 2)
_a("SHA3_384", "SHA3-384", "hash", "resistant", 192, 4)
_a("SHA3_512", "SHA3-512", "hash", "resistant", 256, 5)
_a("SHAKE128", "SHAKE128", "hash", "resistant", 128, 2)
_a("SHAKE256", "SHAKE256", "hash", "resistant", 256, 5)
_a("ASCON_HASH256", "Ascon-Hash256", "hash", "resistant", 128, 2)
_a("SSL_SHA1_MD5", "SSL SHA1+MD5", "hash", "resistant", 0, 0, "broken",
   "Hash concatenado de SSL/TLS <=1.1; migre para TLS 1.3.")
_a("SHA2", "SHA-2 (tamanho indefinido)", "hash", "resistant", 128, 2,
   note="Tamanho não determinado estaticamente.")

# ---------------------------------------------------------------- MACs
_a("HMAC_MD5", "HMAC-MD5", "mac", "resistant", 0, 0, "broken",
   "Use HMAC-SHA-256 ou superior.")
_a("HMAC_SHA1", "HMAC-SHA1", "mac", "resistant", 128, 1, "legacy112",
   "Use HMAC-SHA-256+. SHA-1 é desautorizado em módulos FIPS após 2030.")
_a("HMAC_SHA224", "HMAC-SHA224", "mac", "resistant", 112, 1, "legacy112",
   "Use HMAC-SHA-256 ou superior.")
_a("HMAC_SHA256", "HMAC-SHA256", "mac", "resistant", 256, 5)
_a("HMAC_SHA384", "HMAC-SHA384", "mac", "resistant", 256, 5)
_a("HMAC_SHA512", "HMAC-SHA512", "mac", "resistant", 256, 5)
_a("HMAC_SHA3", "HMAC-SHA3", "mac", "resistant", 256, 5)
_a("CMAC_AES", "CMAC-AES", "mac", "resistant", 128, 1)
_a("CMAC_DES", "CMAC-DES/TDES", "mac", "resistant", 56, 0, "broken",
   "Use CMAC-AES ou HMAC-SHA-256.")

# ---------------------------------------------------------------- Cifras (Tab. 6/7)
FIX_CIPHER = "Use AES-256 em modo autenticado (GCM) ou Ascon-AEAD128."
_a("DES", "DES", "cipher", "resistant", 56, 0, "broken", FIX_CIPHER,
   "Chave de 56 bits; quebrável por força bruta.")
_a("DESX", "DESX", "cipher", "resistant", 56, 0, "broken", FIX_CIPHER)
_a("3DES_112", "3DES (2 chaves)", "cipher", "resistant", 80, 0, "broken", FIX_CIPHER,
   "TDEA 2-key desautorizado (SP 800-131A r2).")
_a("3DES_168", "3DES (3 chaves)", "cipher", "resistant", 112, 0, "broken", FIX_CIPHER,
   "TDEA desautorizado para cifração após 2023 (SP 800-131A r2); bloco de 64 bits (Sweet32).")
_a("RC4", "RC4/ARC4", "cipher", "resistant", 0, 0, "broken", FIX_CIPHER,
   "Vieses estatísticos; proibido em TLS (RFC 7465).")
_a("RC2", "RC2/RC5", "cipher", "resistant", None, 0, "broken", FIX_CIPHER,
   "Não aprovado pelo NIST.")
_a("BLOWFISH", "Blowfish", "cipher", "resistant", None, 0, "broken", FIX_CIPHER,
   "Não aprovado; bloco de 64 bits.")
_a("AES128", "AES-128", "cipher", "resistant", 128, 1,
   fix="Para dados de longa duração considere AES-256 (categoria 5 / CNSA 2.0).")
_a("AES192", "AES-192", "cipher", "resistant", 192, 3)
_a("AES256", "AES-256", "cipher", "resistant", 256, 5)
_a("AES", "AES (tamanho indefinido)", "cipher", "resistant", 128, 1,
   note="Tamanho não determinado estaticamente; assumido AES-128.")
_a("ASCON_AEAD128", "Ascon-AEAD128", "cipher", "resistant", 128, 1)
_a("CHACHA20", "ChaCha20-Poly1305", "cipher", "resistant", 256, 5, "nonstandard",
   note="Forte, porém não aprovado pelo NIST/FIPS.")

# ---------------------------------------------------------------- Modos
_a("ECB", "Modo ECB", "mode", status="broken",
   fix="Use GCM (AEAD) ou CBC/CTR + HMAC (encrypt-then-MAC).",
   note="ECB vaza padrões do texto claro.")
_a("CBC", "Modo CBC", "mode", status="deprecated",
   fix="Prefira GCM; se CBC, autentique (encrypt-then-MAC) para evitar padding oracle.")
_a("CTR", "Modo CTR", "mode", status="deprecated",
   fix="CTR não autentica: combine com HMAC ou use GCM.")
_a("OFB", "Modo OFB", "mode", status="deprecated", fix="Prefira GCM.")
_a("GCM", "Modo GCM", "mode")
_a("KW", "AES Key Wrap (KW/KWP)", "mode")

# ---------------------------------------------------------------- Paddings
_a("PAD_NONE_RSA", "RSA sem padding (raw)", "padding", status="broken",
   fix="Use RSA-OAEP (cifração) ou RSA-PSS (assinatura) — e planeje ML-KEM/ML-DSA.",
   note="RSA textbook é determinístico e maleável.")
_a("PAD_PKCS1V15", "PKCS#1 v1.5", "padding", status="deprecated",
   fix="Cifração: use OAEP (PKCS#1 v1.5 enc é desautorizado — Bleichenbacher). Assinatura: prefira PSS.")
_a("PAD_OAEP_SHA1", "OAEP (MGF1-SHA1)", "padding",
   fix="Prefira OAEP com SHA-256.")
_a("PAD_OAEP", "OAEP", "padding")
_a("PAD_PSS", "PSS", "padding")
_a("PAD_X931", "ANSI X9.31", "padding", status="broken",
   fix="Geração de assinatura X9.31 desautorizada (SP 800-131A r2); use PSS.")
_a("PAD_ZERO", "Zero padding", "padding", status="deprecated",
   fix="Zero padding é ambíguo; use PKCS#7 ou modo AEAD.")

# ---------------------------------------------------------------- Assimétricos vulneráveis (Tab. 2/4)
FIX_KEM = "Migre para ML-KEM-768 (FIPS 203) ou híbrido X25519MLKEM768 durante a transição."
FIX_SIG = "Migre para ML-DSA-65 (FIPS 204) ou SLH-DSA (FIPS 205); considere assinatura dupla/composta na transição."


def _rsa(bits):
    if bits < 2048:
        st, cat, eff = "broken", 0, {512: 50, 1024: 80}.get(bits, 80 if bits < 1900 else 100)
    elif bits < 3072:
        st, cat, eff = "acceptable", 0, 112
    elif bits < 7680:
        st, cat, eff = "acceptable", 0, 128
    else:
        st, cat, eff = "acceptable", 0, 192
    _a(f"RSA{bits}", f"RSA-{bits}", "asym", "vulnerable", eff, cat, st,
       f"{FIX_KEM} / {FIX_SIG}",
       "Chave RSA < 2048 bits é desautorizada." if st == "broken" else
       ("RSA-2048 = 112 bits clássicos." if eff == 112 else ""))


for _b in (512, 1024, 1152, 1408, 1536, 1976, 1984, 2048, 2304, 2560, 2816, 3072, 4096, 8192):
    _rsa(_b)

_a("RSA", "RSA", "asym", "vulnerable", None, 0, "acceptable", f"{FIX_KEM} / {FIX_SIG}")
_a("DSA", "DSA", "sig", "vulnerable", 112, 0, "broken", FIX_SIG,
   "FIPS 186-5 removeu DSA para geração de assinaturas (apenas verificação legada).")
_a("DSA2048", "DSA-2048", "sig", "vulnerable", 112, 0, "broken", FIX_SIG,
   "FIPS 186-5 removeu DSA para geração de assinaturas.")
_a("DSA3072", "DSA-3072", "sig", "vulnerable", 128, 0, "broken", FIX_SIG,
   "FIPS 186-5 removeu DSA para geração de assinaturas.")
_a("DH", "Diffie-Hellman (FFC)", "kem", "vulnerable", None, 0, "acceptable", FIX_KEM)
_a("DH_RFC5114_2048", "DH RFC 5114 2048", "kem", "vulnerable", 112, 0, "legacy112", FIX_KEM,
   "Grupos RFC 5114 não são safe-prime e oferecem 112 bits.")
_a("DH_FFDHE2048", "DH ffdhe2048 (RFC 7919)", "kem", "vulnerable", 112, 0, "acceptable", FIX_KEM,
   "112 bits clássicos.")
_a("DH_FFDHE3072", "DH ffdhe3072 (RFC 7919)", "kem", "vulnerable", 128, 0, "acceptable", FIX_KEM)
_a("DH_WEAK", "DH < 2048 bits", "kem", "vulnerable", 80, 0, "broken", FIX_KEM,
   "Grupo DH < 2048 bits (Logjam).")
_a("ECDH", "ECDH", "kem", "vulnerable", 128, 0, "acceptable", FIX_KEM)
_a("ECDSA", "ECDSA", "sig", "vulnerable", 128, 0, "acceptable", FIX_SIG)
_a("ECC", "ECC (uso indefinido)", "asym", "vulnerable", 128, 0, "acceptable", f"{FIX_KEM} / {FIX_SIG}")
_a("MQV", "MQV/ECMQV", "kem", "vulnerable", 128, 0, "acceptable", FIX_KEM)
_a("ED25519", "Ed25519", "sig", "vulnerable", 128, 0, "acceptable", FIX_SIG)
_a("ED448", "Ed448", "sig", "vulnerable", 224, 0, "acceptable", FIX_SIG)
_a("X25519", "X25519", "kem", "vulnerable", 128, 0, "acceptable",
   "Combine com ML-KEM: X25519MLKEM768 (TLS 1.3) / mlkem768x25519-sha256 (SSH).")
_a("X448", "X448", "kem", "vulnerable", 224, 0, "acceptable", FIX_KEM)
_a("ELGAMAL", "ElGamal", "asym", "vulnerable", None, 0, "nonstandard", FIX_KEM)


def _curve(id, name, bits, status=None, note=""):
    if status is None:
        status = "broken" if bits < 112 else ("legacy112" if bits < 128 else "acceptable")
    _a(id, name, "asym", "vulnerable", bits, 0, status, f"{FIX_KEM} / {FIX_SIG}",
       note or ("Curva com < 112 bits de segurança." if bits < 112 else
                "Curva de 112 bits: desautorizada em 2030." if bits < 128 else ""))


for _n, _bits in (("SECP112R1", 56), ("SECP112R2", 56), ("SECP128R1", 64), ("SECP128R2", 64),
                  ("SECP160K1", 80), ("SECP160R1", 80), ("SECP160R2", 80),
                  ("SECP192K1", 96), ("SECP192R1", 96), ("PRIME192V2", 96), ("PRIME192V3", 96),
                  ("SECP224K1", 112), ("SECP224R1", 112),
                  ("PRIME239V1", 119), ("PRIME239V2", 119), ("PRIME239V3", 119),
                  ("SECP256R1", 128), ("SECP384R1", 192), ("SECP521R1", 256)):
    _curve(_n, {"SECP256R1": "P-256", "SECP384R1": "P-384", "SECP521R1": "P-521",
                "SECP224R1": "P-224", "SECP192R1": "P-192"}.get(_n, _n.lower()), _bits)
_curve("SECP256K1", "secp256k1", 128, "nonstandard",
       "SP 800-186 admite secp256k1 apenas para aplicações blockchain.")
for _sz in (160, 192, 224, 256, 320, 384, 512):
    for _t in ("R1", "T1"):
        _curve(f"BRAINPOOLP{_sz}{_t}", f"brainpoolP{_sz}{_t.lower()}", _sz // 2,
               None if _sz < 256 else "nonstandard",
               "" if _sz < 256 else "Brainpool: fora das curvas recomendadas pelo SP 800-186.")
_a("ALT_BN128", "alt_bn128 (BN254)", "sig", "vulnerable", 100, 0, "broken", FIX_SIG,
   "Curva de emparelhamento com ~100 bits após ataques exTNFS; restrita a ecossistema Ethereum.")

# ---------------------------------------------------------------- PQC (Tab. 3/5)
for _p, _bits, _cat in (("512", 128, 1), ("768", 192, 3), ("1024", 256, 5)):
    _a(f"ML_KEM_{_p}", f"ML-KEM-{_p}", "kem", "resistant", _bits, _cat,
       fix="" if _p != "512" else "NIST recomenda ML-KEM-768 como parâmetro padrão.",
       refs=("FIPS 203",))
_a("ML_KEM", "ML-KEM", "kem", "resistant", 192, 3, refs=("FIPS 203",))
for _p, _bits, _cat in (("44", 128, 2), ("65", 192, 3), ("87", 256, 5)):
    _a(f"ML_DSA_{_p}", f"ML-DSA-{_p}", "sig", "resistant", _bits, _cat,
       fix="" if _p != "44" else "ML-DSA-44 cai p/ categoria 1 com RBG < 192 bits; considere ML-DSA-65.",
       refs=("FIPS 204",))
_a("ML_DSA", "ML-DSA", "sig", "resistant", 192, 3, refs=("FIPS 204",))
for _h in ("SHA2", "SHAKE"):
    for _sz, _cat in (("128", 1), ("192", 3), ("256", 5)):
        for _v in ("S", "F"):
            _a(f"SLH_DSA_{_h}_{_sz}{_v}", f"SLH-DSA-{_h}-{_sz}{_v.lower()}", "sig", "resistant",
               int(_sz), _cat, refs=("FIPS 205",))
_a("SLH_DSA", "SLH-DSA", "sig", "resistant", 128, 1, refs=("FIPS 205",))
_a("LMS", "LMS/HSS", "sig", "resistant", 192, 3,
   fix="Assinatura com estado: garanta controle rígido do índice OTS (nunca reutilizar).",
   note="Indicado só para firmware/code signing (SP 800-208).", refs=("SP 800-208",))
_a("XMSS", "XMSS/XMSS^MT", "sig", "resistant", 192, 3,
   fix="Assinatura com estado: garanta controle rígido do índice OTS (nunca reutilizar).",
   refs=("SP 800-208",))
_a("HQC", "HQC", "kem", "resistant", 128, 1, "pending",
   note="Selecionado como alternativa ao ML-KEM; FIPS em elaboração.")
_a("FN_DSA", "FN-DSA (Falcon)", "sig", "resistant", 128, 1, "pending",
   note="FIPS em elaboração.")
_a("KYBER_PRE", "Kyber (pré-padrão)", "kem", "resistant", 192, 3, "prestandard",
   "Migre para ML-KEM (FIPS 203 final): Kyber de rodada não interopera com ML-KEM.")
_a("DILITHIUM_PRE", "Dilithium (pré-padrão)", "sig", "resistant", 192, 3, "prestandard",
   "Migre para ML-DSA (FIPS 204 final).")
_a("SPHINCS_PRE", "SPHINCS+ (pré-padrão)", "sig", "resistant", 128, 1, "prestandard",
   "Migre para SLH-DSA (FIPS 205 final).")
_a("NTRU_PRIME", "sntrup761", "kem", "resistant", 128, 1, "nonstandard",
   "Não padronizado pelo NIST; prefira mlkem768x25519-sha256 no SSH.")

# Híbridos (IR 8547 §3.2)
_a("X25519MLKEM768", "X25519MLKEM768", "kem", "hybrid", 192, 3)
_a("SECP256R1MLKEM768", "SecP256r1MLKEM768", "kem", "hybrid", 192, 3)
_a("SECP384R1MLKEM1024", "SecP384r1MLKEM1024", "kem", "hybrid", 256, 5)
_a("MLKEM768X25519_SSH", "mlkem768x25519-sha256", "kem", "hybrid", 192, 3)
_a("SNTRUP761X25519_SSH", "sntrup761x25519-sha512", "kem", "hybrid", 128, 1, "nonstandard",
   "Híbrido com componente não-NIST; prefira mlkem768x25519-sha256.")
_a("X25519KYBER768_PRE", "X25519Kyber768Draft00", "kem", "hybrid", 192, 3, "prestandard",
   "Codepoint de rascunho; migre para X25519MLKEM768.")
_a("COMPOSITE_SIG", "Assinatura composta ML-DSA+clássica", "sig", "hybrid", 192, 3)

# ---------------------------------------------------------------- Protocolos
FIX_TLS = "Use TLS 1.3 (obrigatório p/ órgãos federais até 02/01/2030) com grupo híbrido X25519MLKEM768."
_a("SSLV2", "SSLv2", "protocol", status="broken", fix=FIX_TLS)
_a("SSLV3", "SSLv3", "protocol", status="broken", fix=FIX_TLS)
_a("TLS10", "TLS 1.0", "protocol", status="broken", fix=FIX_TLS)
_a("TLS11", "TLS 1.1", "protocol", status="broken", fix=FIX_TLS)
_a("TLS12", "TLS 1.2", "protocol", status="deprecated", fix=FIX_TLS,
   note="TLS 1.2 não suporta os grupos híbridos ML-KEM padronizados.")
_a("TLS13", "TLS 1.3", "protocol")
_a("WEAK_SUITE", "Cipher suite fraca", "protocol", status="broken",
   fix="Remova suites com RC4/DES/3DES/NULL/EXPORT/MD5/anon.")
_a("SSH_DH_SHA1", "SSH kex com SHA-1", "protocol", status="broken",
   fix="Use mlkem768x25519-sha256 (OpenSSH >= 9.9).")
_a("SSH_RSA_SHA1", "ssh-rsa (SHA-1)", "protocol", status="broken",
   fix="Use rsa-sha2-256/512 ou ssh-ed25519 — e planeje assinaturas PQC.")

# ---------------------------------------------------------------- Outros
_a("PRIVATE_KEY", "Chave privada no repositório", "other", status="broken",
   fix="Remova a chave do repositório, revogue/rotacione e use HSM/cofre de segredos.")
_a("TLS_NO_VERIFY", "Validação de certificado desativada", "other", status="broken",
   fix="Nunca desative a verificação de certificado/hostname.")
_a("JWT_NONE", "JWT alg=none", "other", status="broken",
   fix="Rejeite alg=none; fixe a lista de algoritmos aceitos.")
_a("EFT_TDES", "Operação EFT/pagamentos (TDES legado)", "other", status="deprecated",
   fix="Migre chaves de pagamento para AES (DUKPT AES X9.24-3, TR-31 key block 'D').")


def get(alg_id: str) -> Alg:
    return ALGS[alg_id]


def rsa_from_bits(bits: int) -> str:
    """Mapeia um tamanho arbitrário de RSA para um id do catálogo."""
    key = f"RSA{bits}"
    if key in ALGS:
        return key
    _rsa(bits)
    return key


def dh_from_bits(bits: int) -> str:
    return "DH_WEAK" if bits < 2048 else ("DH_FFDHE2048" if bits < 3072 else "DH_FFDHE3072")


# Pesos de força simétrica por categoria PQ (usado na dimensão D3)
CATEGORY_SCORE = {5: 10.0, 4: 9.0, 3: 8.0, 2: 7.0, 1: 6.0, 0: 3.0}
