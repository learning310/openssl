/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/deprecated.h"

#include "crypto/ec.h"
#include "sm2_gmi.h"

#ifdef OSSL_SM2_GMI_ASM

# include <openssl/rand.h>
# include <openssl/obj_mac.h>
# include <string.h>

# define SM2_GMI_STATUS_ERR 0x40

static int sm2_gmi_usable(const EC_KEY *key, const EVP_MD *md)
{
    const EC_GROUP *group;

    if (!OSSL_SM2_GMI_CAPABLE)
        return 0;
    if (key == NULL || (group = EC_KEY_get0_group(key)) == NULL)
        return 0;
    if (EC_GROUP_get_curve_name(group) != NID_sm2)
        return 0;
    if (md != NULL && EVP_MD_get_type(md) != NID_sm3)
        return 0;
    return 1;
}

/*
 * The instruction generates the ephemeral k internally, so it does not
 * follow the OpenSSL RNG.  Keep the existing deterministic-test workaround,
 * but do it NULL-safely.  This should eventually be replaced by an explicit
 * capability override (e.g. a third OPENSSL_ia32cap environment group).
 */
static int sm2_gmi_rng_ok(const EC_KEY *key)
{
    EVP_RAND_CTX *rctx;
    EVP_RAND *rand;
    const char *name;

    rctx = RAND_get0_private(ossl_ec_key_get_libctx(key));
    if (rctx == NULL)
        return 0;
    rand = EVP_RAND_CTX_get0_rand(rctx);
    if (rand == NULL)
        return 0;
    name = EVP_RAND_get0_name(rand);
    return name == NULL || strcmp(name, "FAKE") != 0;
}

static unsigned char *sm2_gmi_scratch(void)
{
    return OPENSSL_zalloc(OSSL_SM2_GMI_SCRATCH_SIZE);
}

int ossl_sm2_gmi_encrypt(const EC_KEY *key, const EVP_MD *md,
                         const unsigned char *msg, size_t msg_len,
                         unsigned char *ciphertext, size_t *ciphertext_len)
{
    unsigned char *pubkey = NULL, *scratch = NULL;
    size_t pubkey_len, len = 0;
    int status, ret = 0;

    if (!sm2_gmi_usable(key, md) || !sm2_gmi_rng_ok(key))
        return 0;

    pubkey_len = EC_KEY_key2buf(key, POINT_CONVERSION_UNCOMPRESSED,
                                &pubkey, NULL);
    if (pubkey_len == 0)
        return 0;

    scratch = sm2_gmi_scratch();
    if (scratch == NULL)
        goto done;

    status = ossl_gmi_sm2_encrypt(msg, msg_len, pubkey, scratch,
                                  ciphertext, &len);
    if ((status & SM2_GMI_STATUS_ERR) == 0) {
        *ciphertext_len = len;
        ret = 1;
    }

 done:
    OPENSSL_clear_free(pubkey, pubkey_len);
    OPENSSL_free(scratch);
    return ret;
}

int ossl_sm2_gmi_decrypt(const EC_KEY *key, const EVP_MD *md,
                         const unsigned char *ciphertext,
                         size_t ciphertext_len,
                         unsigned char *ptext, size_t *ptext_len)
{
    unsigned char *privkey = NULL, *scratch = NULL;
    size_t privkey_len, len = 0;
    int status, ret = 0;

    if (!sm2_gmi_usable(key, md))
        return 0;

    privkey_len = EC_KEY_priv2buf(key, &privkey);
    if (privkey_len == 0)
        return 0;

    scratch = sm2_gmi_scratch();
    if (scratch == NULL)
        goto done;

    status = ossl_gmi_sm2_decrypt(ciphertext, ciphertext_len, privkey,
                                  scratch, ptext, &len);
    if ((status & SM2_GMI_STATUS_ERR) == 0) {
        *ptext_len = len;
        ret = 1;
    }

 done:
    OPENSSL_clear_free(privkey, privkey_len);
    OPENSSL_free(scratch);
    return ret;
}

int ossl_sm2_gmi_sign(const EC_KEY *key, const unsigned char *dgst,
                      unsigned char *sig, unsigned int *siglen)
{
    unsigned char *privkey = NULL, *scratch = NULL;
    size_t privkey_len, len = 0;
    int status, ret = 0;

    if (!sm2_gmi_usable(key, NULL) || !sm2_gmi_rng_ok(key))
        return 0;

    privkey_len = EC_KEY_priv2buf(key, &privkey);
    if (privkey_len == 0)
        return 0;

    scratch = sm2_gmi_scratch();
    if (scratch == NULL)
        goto done;

    status = ossl_gmi_sm2_sign(dgst, privkey, scratch, sig, &len);
    if ((status & SM2_GMI_STATUS_ERR) == 0) {
        *siglen = (unsigned int)len;
        ret = 1;
    }

 done:
    OPENSSL_clear_free(privkey, privkey_len);
    OPENSSL_free(scratch);
    return ret;
}

int ossl_sm2_gmi_verify(const EC_KEY *key, const unsigned char *dgst,
                        const unsigned char *sig)
{
    unsigned char *pubkey = NULL, *scratch = NULL;
    size_t pubkey_len;
    int ret = 0;

    if (!sm2_gmi_usable(key, NULL))
        return 0;

    pubkey_len = EC_KEY_key2buf(key, POINT_CONVERSION_UNCOMPRESSED,
                                &pubkey, NULL);
    if (pubkey_len == 0)
        return 0;

    scratch = sm2_gmi_scratch();
    if (scratch == NULL)
        goto done;

    ret = ossl_gmi_sm2_verify(dgst, pubkey, sig, scratch) != 0;

 done:
    OPENSSL_clear_free(pubkey, pubkey_len);
    OPENSSL_free(scratch);
    return ret;
}

#else

int ossl_sm2_gmi_encrypt(const EC_KEY *key, const EVP_MD *md,
                         const unsigned char *msg, size_t msg_len,
                         unsigned char *ciphertext, size_t *ciphertext_len)
{
    return 0;
}

int ossl_sm2_gmi_decrypt(const EC_KEY *key, const EVP_MD *md,
                         const unsigned char *ciphertext,
                         size_t ciphertext_len,
                         unsigned char *ptext, size_t *ptext_len)
{
    return 0;
}

int ossl_sm2_gmi_sign(const EC_KEY *key, const unsigned char *dgst,
                      unsigned char *sig, unsigned int *siglen)
{
    return 0;
}

int ossl_sm2_gmi_verify(const EC_KEY *key, const unsigned char *dgst,
                        const unsigned char *sig)
{
    return 0;
}

#endif
