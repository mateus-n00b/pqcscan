#include <oqs/oqs.h>
#include <openssl/evp.h>

/* Serviço migrado: ML-KEM p/ transporte de chaves, ML-DSA p/ assinatura,
   mantendo ECDSA P-384 apenas para clientes legados (assinatura dupla). */

OQS_KEM *novo_kem(void)
{
    return OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
}

OQS_SIG *nova_assinatura(void)
{
    return OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
}

EVP_PKEY *chave_firmware(void)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, "SLH-DSA-SHA2-256s");
}

int assinatura_legada(void)
{
    return NID_secp384r1;   /* legado, remoção prevista 2030 */
}

int cifra(EVP_CIPHER_CTX *ctx, const unsigned char *k, const unsigned char *iv)
{
    return EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, k, iv);
}

const EVP_MD *hash(void)
{
    return EVP_sha384();
}
