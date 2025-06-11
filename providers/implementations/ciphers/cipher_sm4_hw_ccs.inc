/*
 * Copyright 2023 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*-
 * Zhaoxin SM4 instruction support for ecb, cbc, ofb, cfb, ctr modes.
 * This file is included by cipher_sm4_hw.c
 */

static int cipher_hw_x86_ccs_sm4_initkey(PROV_CIPHER_CTX *dat, const uint8_t *key, size_t keylen)
{
    PROV_SM4_CTX *ctx = (PROV_SM4_CTX *)dat;
    SM4_KEY *ks = &ctx->ks.ks;
    memcpy(ks->rk, key, 16);
    dat->ks = ks;
    return 1;
}

static int cipher_hw_x86_ccs_sm4_ecb(PROV_CIPHER_CTX *dat, unsigned char *out,
                                     const unsigned char *in, size_t len)
{
    uint32_t ctl = dat->enc ? 0x60 : 0x61;
    ccs_mode_encrypt(out, in, dat->ks, len / 16, 0, ctl);
    return 1;
}

static int cipher_hw_x86_ccs_sm4_cbc(PROV_CIPHER_CTX *dat, unsigned char *out,
                                     const unsigned char *in, size_t len)
{
    uint32_t ctl = dat->enc ? 0xa0 : 0xa1;
    ccs_mode_encrypt(out, in, dat->ks, len / 16, dat->iv, ctl);
    return 1;
}

static void ctr128_inc(unsigned char *counter)
{
    uint32_t n = 16, c = 1;
    do {
        --n;
        c += counter[n];
        counter[n] = (u8)c;
        c >>= 8;
    } while (n);
}

static void ctr16_dec(unsigned char *counter)
{
    uint32_t n = 2, c = 1;
    do {
        --n;
        if (counter[n] >= c) {
            counter[n] -= (u8)c;
            break;
        } else {
            counter[n] = 0xff;
            c = 1;
        }
    } while (n);
}

static int cipher_hw_x86_ccs_sm4_ctr(PROV_CIPHER_CTX *dat, unsigned char *out,
                               const unsigned char *in, size_t len)
{
    uint32_t ctl = dat->enc ? 0x420 : 0x421;
    uint32_t number;
    uint32_t n = dat->num;
    unsigned char *ecount_buf = dat->buf;

    while (n && len) {
        *(out++) = *(in++) ^ ecount_buf[n];
        --len;
        n = (n + 1) % 16;
    }

    while (len >= 16) {
        uint16_t counter = ((uint16_t)dat->iv[14] << 8) | (uint16_t) dat->iv[15];
        uint32_t sum = (uint32_t) counter + len / 16;

        if (sum > UINT16_MAX) {
            number = UINT16_MAX - counter + 1;
            ccs_mode_encrypt(out, in, dat->ks, number, dat->iv, ctl);
            ctr16_dec(dat->iv + 14);
            ctr128_inc(dat->iv);
            len -= number * 16;
            out += number * 16;
            in += number * 16;

            number = sum - UINT16_MAX - 1;
            if (!number)
                break;

            if (number <= UINT16_MAX) {
                ccs_mode_encrypt(out, in, dat->ks, number, dat->iv, ctl);
            } else {
                number = UINT16_MAX;
                ccs_mode_encrypt(out, in, dat->ks, number, dat->iv, ctl);
            }
        } else {
            number = len / 16;
            ccs_mode_encrypt(out, in, dat->ks, number, dat->iv, ctl);
        }
        len -= number * 16;
        out += number * 16;
        in += number * 16;
        n = 0;
    }

    if (len) {
        ccs_mode_encrypt(ecount_buf, dat->iv, dat->ks, 1, 0, 0x60);
        ctr128_inc(dat->iv);
        while (len--) {
            out[n] = in[n] ^ ecount_buf[n];
            n++;
        }
    }

    dat->num = n;

    return 1;
}

static int cipher_hw_x86_ccs_sm4_cfb128(PROV_CIPHER_CTX *dat, unsigned char *out,
                                     const unsigned char *in, size_t len)
{
    uint32_t ctl = dat->enc ? 0x120 : 0x121;
    uint32_t number;
    uint32_t n = dat->num;

    if (dat->enc) {
        while (n && len) {
            *(out++) = dat->iv[n] ^= *(in++);
            --len;
            n = (n + 1) % 16;
        }

        if (len >= 16) {
            number = len / 16;
            ccs_mode_encrypt(out, in, dat->ks, number, dat->iv, ctl);
            len -= number * 16;
            out += number * 16;
            in += number * 16;
            n = 0;
        }

        if (len) {
            ccs_mode_encrypt(dat->iv, dat->iv, dat->ks, 1, 0, 0x60);
            while (len--) {
                out[n] = dat->iv[n] ^= in[n];
                n++;
            }
        }
    } else {
        while (n && len) {
            unsigned char c;
            *(out++) = dat->iv[n] ^ (c = *(in++));
            dat->iv[n] = c;
            --len;
            n = (n + 1) % 16;
        }

        if (len >= 16) {
            number = len / 16;
            ccs_mode_encrypt(out, in, dat->ks, number, dat->iv, ctl);
            len -= number * 16;
            out += number * 16;
            in += number * 16;
            n = 0;
        }

        if (len) {
            ccs_mode_encrypt(dat->iv, dat->iv, dat->ks, 1, 0, 0x60);
            while (len--) {
                unsigned char c;
                out[n] = dat->iv[n] ^ (c = in[n]);
                dat->iv[n] = c;
                ++n;
            }
        }
    }

    dat->num = n;

    return 1;
}

static int cipher_hw_x86_ccs_sm4_ofb128(PROV_CIPHER_CTX *dat, unsigned char *out,
                                     const unsigned char *in, size_t len)
{
    uint32_t ctl = dat->enc ? 0x220 : 0x221;
    uint32_t number;
    uint32_t n = dat->num;

    while (n && len) {
        *(out++) = *(in++) ^ dat->iv[n];
        --len;
        n = (n + 1) % 16;
    }

    if (len >= 16) {
        number = len / 16;
        ccs_mode_encrypt(out, in, dat->ks, number, dat->iv, ctl);
        len -= number * 16;
        out += number * 16;
        in += number * 16;
        n = 0;
    }


    if (len) {
        ccs_mode_encrypt(dat->iv, dat->iv, dat->ks, 1, 0, 0x60);
        while (len--) {
            out[n] = in[n] ^ dat->iv[n];
            n++;
        }
    }

    dat->num = n;

    return 1;
}

#define PROV_CIPHER_HW_declare(mode)                                    \
static const PROV_CIPHER_HW x86_ccs_sm4_##mode = {                      \
    cipher_hw_x86_ccs_sm4_initkey,                                      \
    cipher_hw_x86_ccs_sm4_##mode,                                       \
    cipher_hw_sm4_copyctx                                               \
};
#define PROV_CIPHER_HW_select(mode)                                     \
if (CCS_CAPABLE)                                                        \
    return &x86_ccs_sm4_##mode;
