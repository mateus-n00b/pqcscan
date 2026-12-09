#include "dinamo.h"

/* Serviço migrado: ML-KEM p/ transporte de chaves, ML-DSA p/ assinatura,
   mantendo ECDSA P-384 apenas para clientes legados (assinatura dupla). */

static const int KEM_ALG      = ALG_ML_KEM_768;
static const int SIG_ALG      = ALG_ML_DSA_65;
static const int SIG_ALG_LEG  = ALG_ECC_SECP384R1;   /* legado, remoção prevista 2030 */

int gera_chaves(HSESSIONCTX hSession)
{
    HKEYCTX hKey = NULL;
    DGenerateKey(hSession, "kem", KEM_ALG, 0, &hKey);
    DGenerateKey(hSession, "sig", SIG_ALG, 0, &hKey);
    DGenerateKey(hSession, "fw_sign", ALG_SLH_DSA_SHA2_256S, 0, &hKey);
    DGenerateKey(hSession, "dek", ALG_AES_256, 0, &hKey);
    return 0;
}

int encapsula(HSESSIONCTX hSession, const BYTE *pk, DWORD pkLen, void *out)
{
    return DKemEncaps(hSession, DN_KEM_ENCAPS_OPT_ML_KEM, NULL, pk, pkLen, out, 0);
}

int cifra(HKEYCTX hKey, BYTE *buf, DWORD *len)
{
    DWORD dwMode = MODE_GCM;
    DSetKeyParam(hKey, DKP_MODE, (BYTE *)&dwMode, sizeof(dwMode), 0);
    return DEncrypt(hKey, NULL, TRUE, 0, buf, len, *len);
}

int hash(HSESSIONCTX hSession, HHASHCTX *h)
{
    return DCreateHash(hSession, ALG_SHA2_384, 0, 0, h);
}
