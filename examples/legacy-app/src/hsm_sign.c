#include <stdio.h>
#include "dinamo.h"

/* Rotinas legadas de assinatura e cifração usando o HSM Dinamo.
   Comentário com ALG_MD5 não deve gerar achado. */

int gera_chaves(HSESSIONCTX hSession)
{
    HKEYCTX hKey = NULL;
    int nRet;

    nRet = DGenerateKey(hSession, "chave_assinatura", ALG_RSA_1024, EXPORTABLE_KEY, &hKey);
    nRet = DGenerateKey(hSession, "chave_tls", ALG_ECC_SECP256R1, 0, &hKey);
    nRet = DGenerateKey(hSession, "chave_dados", ALG_3DES_168, 0, &hKey);
    nRet = DGenerateKey(hSession, "chave_magica", 6, 0, &hKey);   /* 6 == ALG_RSA_2048 */
    return nRet;
}

int assina(HSESSIONCTX hSession, HKEYCTX hKey, BYTE *pbData, DWORD dwLen)
{
    HHASHCTX hHash = NULL;
    BYTE sig[512];
    DWORD dwSig = sizeof(sig);

    DCreateHash(hSession, ALG_SHA1, 0, 0, &hHash);
    DCreateHash(hSession, 1, 0, 0, &hHash);                        /* 1 == ALG_MD5 */
    DHashData(hHash, pbData, dwLen, 0);
    return DSignHash(hHash, hKey, 0, sig, &dwSig);
}

int cifra(HKEYCTX hKey, BYTE *buf, DWORD *len)
{
    DWORD dwMode = MODE_ECB;
    DWORD dwPad  = D_PKCS1_PADDING;
    DSetKeyParam(hKey, DKP_MODE, (BYTE *)&dwMode, sizeof(dwMode), 0);
    return DEncrypt(hKey, NULL, TRUE, 0, buf, len, *len);
}

int acordo(HSESSIONCTX hSession)
{
    BYTE out[256]; DWORD outLen = sizeof(out);
    return DGenEcdhKey(hSession, DN_GEN_KEY_X9_63_SHA256, "ecdh_priv", NULL, 0, out, &outLen, 0);
}

int pagamentos(HSESSIONCTX hSession)
{
    return DGenerateDUKPT(hSession, NULL, NULL, 0);
}
