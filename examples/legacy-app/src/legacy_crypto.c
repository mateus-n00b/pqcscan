#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/md5.h>
#include <openssl/sha.h>

/* Rotinas legadas de assinatura e cifração com OpenSSL.
   Comentário com MD5 não deve gerar achado. */

EVP_PKEY *gera_chave_assinatura(void)
{
    return EVP_RSA_gen(1024);
}

EC_KEY *gera_chave_tls(void)
{
    return EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
}

int digest_legado(const unsigned char *d, size_t n, unsigned char *out)
{
    SHA1(d, n, out);
    MD5(d, n, out);
    return 1;
}

int cifra(EVP_CIPHER_CTX *ctx, const unsigned char *k)
{
    EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, k, NULL);
    return EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, k, NULL);
}

int cifra_rsa(RSA *rsa, const unsigned char *in, int n, unsigned char *out)
{
    return RSA_public_encrypt(n, in, out, rsa, RSA_PKCS1_PADDING);
}

int acordo(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *len)
{
    return EVP_PKEY_derive(ctx, out, len);   /* ECDH P-256 */
}
