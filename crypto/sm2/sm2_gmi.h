/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_CRYPTO_SM2_GMI_H
# define OSSL_CRYPTO_SM2_GMI_H
# pragma once

# include <stddef.h>
# include <openssl/ec.h>
# include <openssl/evp.h>

# if !defined(I386_ONLY) && \
     (defined(__i386) || defined(__i386__) || defined(_M_IX86) || \
      defined(__x86_64) || defined(__x86_64__) || defined(_M_AMD64) || defined(_M_X64)) && \
     defined(OPENSSL_SM2_ASM) && !defined(OPENSSL_NO_ASM)
#  define OSSL_SM2_GMI_ASM
#  include "internal/cryptlib.h"
#  define OSSL_SM2_GMI_CAPABLE ((OPENSSL_ia32cap_P[4] & 0x3) == 0x3)
#  define OSSL_SM2_GMI_SCRATCH_SIZE 8192

int ossl_gmi_sm2_encrypt(const unsigned char *msg, size_t msg_len,
                         const unsigned char *pubkey, const void *scratch,
                         unsigned char *out, size_t *out_len);
int ossl_gmi_sm2_decrypt(const unsigned char *ct, size_t ct_len,
                         const unsigned char *privkey, const void *scratch,
                         unsigned char *out, size_t *out_len);
int ossl_gmi_sm2_sign(const unsigned char *dgst,
                      const unsigned char *privkey, const void *scratch,
                      unsigned char *sig, size_t *sig_len);
int ossl_gmi_sm2_verify(const unsigned char *dgst,
                        const unsigned char *pubkey,
                        const unsigned char *sig, const void *scratch);
# endif

/*
 * C-level wrappers.  Return 1 when the hardware completed the operation and
 * wrote the full result, 0 when the caller should fall back to software.
 */
int ossl_sm2_gmi_encrypt(const EC_KEY *key, const EVP_MD *md,
                         const unsigned char *msg, size_t msg_len,
                         unsigned char *ciphertext, size_t *ciphertext_len);
int ossl_sm2_gmi_decrypt(const EC_KEY *key, const EVP_MD *md,
                         const unsigned char *ciphertext,
                         size_t ciphertext_len,
                         unsigned char *ptext, size_t *ptext_len);
int ossl_sm2_gmi_sign(const EC_KEY *key, const unsigned char *dgst,
                      unsigned char *sig, unsigned int *siglen);
int ossl_sm2_gmi_verify(const EC_KEY *key, const unsigned char *dgst,
                        const unsigned char *sig);

#endif                          /* OSSL_CRYPTO_SM2_GMI_H */
