/*
 * Copyright 2023 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

static int ccs_xts_sm4_set_key(const uint8_t *key, SM4_KEY *ks) 
{
    memcpy(ks->rk, key, 16);
}

static int x86_ccs_sm4_xts_initkey(PROV_CIPHER_CTX *ctx,
                                        const unsigned char *key,
                                        size_t keylen)
{
    PROV_SM4_XTS_CTX *xctx = (PROV_SM4_XTS_CTX *)ctx;
    OSSL_xts_stream_fn stream_fn = NULL;
    OSSL_xts_stream_fn stream_gb_fn = NULL;

    XTS_SET_KEY_FN(ccs_xts_sm4_set_key,
                   ccs_xts_sm4_set_key,
                   ccs_sm4_ecb_encrypt,
                   ccs_sm4_ecb_decrypt,
                   stream_fn, stream_gb_fn);
    return 1;
}

static const PROV_CIPHER_HW x86_ccs_sm4_xts = {
    x86_ccs_sm4_xts_initkey,
    NULL,
    cipher_hw_sm4_xts_copyctx
};

const PROV_CIPHER_HW *ossl_prov_cipher_hw_sm4_xts(size_t keybits)
{
    if (OPENSSL_ia32cap_P[4] & 0x20)
        return &x86_ccs_sm4_xts;
    else
        return &sm4_generic_xts;
}
