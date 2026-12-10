/*
 * Copyright 2001-2021 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*-
 * AES-NI support for AES modes ecb, cbc, ofb, cfb, ctr.
 * This file is included by cipher_aes_hw.c
 */

static int cipher_hw_aesni_initkey(PROV_CIPHER_CTX *dat,
                                   const unsigned char *key, size_t keylen)
{
    int ret;
    PROV_AES_CTX *adat = (PROV_AES_CTX *)dat;
    AES_KEY *ks = &adat->ks.ks;

    dat->ks = ks;

    if ((dat->mode == EVP_CIPH_ECB_MODE || dat->mode == EVP_CIPH_CBC_MODE)
        && !dat->enc) {
        ret = aesni_set_decrypt_key(key, keylen * 8, ks);
        dat->block = (block128_f) aesni_decrypt;
        dat->stream.cbc = dat->mode == EVP_CIPH_CBC_MODE ?
            (cbc128_f) aesni_cbc_encrypt : NULL;
    } else {
        ret = aesni_set_encrypt_key(key, keylen * 8, ks);
        dat->block = (block128_f) aesni_encrypt;
        if (dat->mode == EVP_CIPH_CBC_MODE)
            dat->stream.cbc = (cbc128_f) aesni_cbc_encrypt;
        else if (dat->mode == EVP_CIPH_CTR_MODE)
            dat->stream.ctr = (ctr128_f) aesni_ctr32_encrypt_blocks;
        else
            dat->stream.cbc = NULL;
    }

    if (ret < 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_KEY_SETUP_FAILED);
        return 0;
    }

    return 1;
}

static int cipher_hw_aesni_cbc(PROV_CIPHER_CTX *ctx, unsigned char *out,
                               const unsigned char *in, size_t len)
{
    const AES_KEY *ks = ctx->ks;

    aesni_cbc_encrypt(in, out, len, ks, ctx->iv, ctx->enc);

    return 1;
}

static int cipher_hw_aesni_ecb(PROV_CIPHER_CTX *ctx, unsigned char *out,
                               const unsigned char *in, size_t len)
{
    if (len < ctx->blocksize)
        return 1;

    aesni_ecb_encrypt(in, out, len, ctx->ks, ctx->enc);

    return 1;
}

/* ACE section */

static int cipher_hw_ace_initkey(PROV_CIPHER_CTX *dat,
                                   const unsigned char *key, size_t keylen)
{
    PROV_AES_CTX *ctx = (PROV_AES_CTX *)dat;
    AES_KEY *ks = &ctx->ks.ks;

    if (keylen > 16) {
        if ((dat->mode == EVP_CIPH_ECB_MODE || dat->mode == EVP_CIPH_CBC_MODE)
            && !dat->enc) {
            AES_set_decrypt_key(key, keylen * 8, ks);
        } else {
            AES_set_encrypt_key(key, keylen * 8, ks);
        }
    } else {
        memcpy(ks->rd_key, key, 16);
    }
    dat->ks = ks;

    dat->block = (block128_f) ace_encrypt;

    return 1;
}

static int cipher_hw_ace_ecb(PROV_CIPHER_CTX *ctx, unsigned char *out,
                               const unsigned char *in, size_t len)
{
    uint32_t ctl;

    switch (ctx->keylen) {
    case 16:
        ctl = ctx->enc ? 0xa : 0x20a;
        break;
    case 24:
        ctl = ctx->enc ? 0x48c : 0x68c;
        break;
    case 32:
        ctl = ctx->enc ? 0x88e : 0xa8e;
        break;
    }

    ace_ecb_encrypt(out, in, ctx->ks, len / 16, &ctl);

    return 1;
}

static int cipher_hw_ace_cbc(PROV_CIPHER_CTX *ctx, unsigned char *out,
                               const unsigned char *in, size_t len)
{
    uint32_t ctl;

    switch (ctx->keylen) {
    case 16:
        ctl = ctx->enc ? 0xa : 0x20a;
        break;
    case 24:
        ctl = ctx->enc ? 0x48c : 0x68c;
        break;
    case 32:
        ctl = ctx->enc ? 0x88e : 0xa8e;
        break;
    }

    ace_cbc_encrypt(out, in, ctx->ks, len / 16, ctx->iv, &ctl);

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

static int cipher_hw_ace_ctr(PROV_CIPHER_CTX *ctx, unsigned char *out,
                               const unsigned char *in, size_t len)
{
    uint32_t ctl, number;
    int n = ctx->num;
    unsigned char *ecount_buf = ctx->buf;

    while (n && len) {
        *(out++) = *(in++) ^ ecount_buf[n];
        --len;
        n = (n + 1) % 16;
    }

    switch (ctx->keylen) {
    case 16:
        ctl = ctx->enc ? 0xa : 0x20a;
        break;
    case 24:
        ctl = ctx->enc ? 0x48c : 0x68c;
        break;
    case 32:
        ctl = ctx->enc ? 0x88e : 0xa8e;
        break;
    }


    while (len >= 16) {
        uint16_t counter = ((uint16_t)ctx->iv[14] << 8) | (uint16_t) ctx->iv[15];
        uint32_t sum = (uint32_t) counter + len / 16;

        if (sum > UINT16_MAX) {
            number = UINT16_MAX - counter + 1;
            ace_ctr_encrypt(out, in, ctx->ks, number, ctx->iv, &ctl);
            ctr16_dec(ctx->iv + 14);
            ctr128_inc(ctx->iv);
            len -= number * 16;
            out += number * 16;
            in += number * 16;

            number = sum - UINT16_MAX - 1;
            if (!number)
                break;

            if (number <= UINT16_MAX) {
                ace_ctr_encrypt(out, in, ctx->ks, number, ctx->iv, &ctl);
            } else {
                number = UINT16_MAX;
                ace_ctr_encrypt(out, in, ctx->ks, number, ctx->iv, &ctl);
            }
        } else {
            number = len / 16;
            ace_ctr_encrypt(out, in, ctx->ks, number, ctx->iv, &ctl);
        }
        len -= number * 16;
        out += number * 16;
        in += number * 16;
        n = 0;
    }

    switch (ctx->keylen) {
    case 16:
        ctl = 0xa;
        break;
    case 24:
        ctl = 0x48c;
        break;
    case 32:
        ctl = 0x88e;
        break;
    }

    if (len) {
        ace_ecb_encrypt(ecount_buf, ctx->iv, ctx->ks, 1, &ctl);
        ctr128_inc(ctx->iv);
        while (len--) {
            out[n] = in[n] ^ ecount_buf[n];
            n++;
        }
    }

    ctx->num = n;

    return 1;
}

static int cipher_hw_ace_cfb128(PROV_CIPHER_CTX *ctx, unsigned char *out,
                               const unsigned char *in, size_t len)
{
    uint32_t ctl, ctl_ecb, number;
    int n = ctx->num;

    switch (ctx->keylen) {
    case 16:
        ctl = ctx->enc ? 0xa : 0x20a;
        break;
    case 24:
        ctl = ctx->enc ? 0x48c : 0x68c;
        break;
    case 32:
        ctl = ctx->enc ? 0x88e : 0xa8e;
        break;
    }

    switch (ctx->keylen) {
    case 16:
        ctl_ecb = 0xa;
        break;
    case 24:
        ctl_ecb = 0x48c;
        break;
    case 32:
        ctl_ecb = 0x88e;
        break;
    }

    if (ctx->enc) {
        while (n && len) {
            *(out++) = ctx->iv[n] ^= *(in++);
            --len;
            n = (n + 1) % 16;
        }

        if (len >= 16) {
            number = len / 16;
            ace_cfb_encrypt(out, in, ctx->ks, number, ctx->iv, &ctl);
            len -= number * 16;
            out += number * 16;
            in += number * 16;
            n = 0;
        }

        if (len) {
            ace_ecb_encrypt(ctx->iv, ctx->iv, ctx->ks, 1, &ctl_ecb);
            while (len--) {
                out[n] = ctx->iv[n] ^= in[n];
                n++;
            }
        }
    } else {
        while (n && len) {
            unsigned char c;
            *(out++) = ctx->iv[n] ^ (c = *(in++));
            ctx->iv[n] = c;
            --len;
            n = (n + 1) % 16;
        }

        if (len >= 16) {
            number = len / 16;
            ace_cfb_encrypt(out, in, ctx->ks, number, ctx->iv, &ctl);
            len -= number * 16;
            out += number * 16;
            in += number * 16;
        }

        if (len) {
            ace_ecb_encrypt(ctx->iv, ctx->iv, ctx->ks, 1, &ctl_ecb);
            while (len--) {
                unsigned char c;
                out[n] = ctx->iv[n] ^ (c = in[n]);
                ctx->iv[n] = c;
                ++n;
            }
        }
    }

    ctx->num = n;

    return 1;
}

static int cipher_hw_ace_ofb128(PROV_CIPHER_CTX *ctx, unsigned char *out,
                               const unsigned char *in, size_t len)
{
    uint32_t ctl, number;
    int n = ctx->num;

    switch (ctx->keylen) {
    case 16:
        ctl = ctx->enc ? 0xa : 0x20a;
        break;
    case 24:
        ctl = ctx->enc ? 0x48c : 0x68c;
        break;
    case 32:
        ctl = ctx->enc ? 0x88e : 0xa8e;
        break;
    }

    while (n && len) {
        *(out++) = *(in++) ^ ctx->iv[n];
        --len;
        n = (n + 1) % 16;
    }

    if (len >= 16) {
        number = len / 16;
        ace_ofb_encrypt(out, in, ctx->ks, number, ctx->iv, &ctl);
        len -= number * 16;
        out += number * 16;
        in += number * 16;
    }

    switch (ctx->keylen) {
    case 16:
        ctl = 0xa;
        break;
    case 24:
        ctl = 0x48c;
        break;
    case 32:
        ctl = 0x88e;
        break;
    }

    if (len) {
        ace_ecb_encrypt(ctx->iv, ctx->iv, ctx->ks, 1, &ctl);
        while (len--) {
            out[n] = in[n] ^ ctx->iv[n];
            n++;
        }
    }

    ctx->num = n;

    return 1;
}

/* generic section */

#define cipher_hw_x86_cfb8   ossl_cipher_hw_generic_cfb8
#define cipher_hw_x86_cfb1   ossl_cipher_hw_generic_cfb1

static int cipher_hw_x86_initkey(PROV_CIPHER_CTX *dat,
                                   const unsigned char *key, size_t keylen)
{
    if (AESNI_CAPABLE && ACE_CAPABLE) {
        if ((dat->mode == EVP_CIPH_CTR_MODE || dat->mode == EVP_CIPH_ECB_MODE)) {
            return cipher_hw_aesni_initkey(dat, key, keylen);
        } else {
            return cipher_hw_ace_initkey(dat, key, keylen);
        }
    } else if (AESNI_CAPABLE) {
        return cipher_hw_aesni_initkey(dat, key, keylen);
    } else {
        return cipher_hw_ace_initkey(dat, key, keylen);
    }
}

static int cipher_hw_x86_ecb(PROV_CIPHER_CTX *ctx, unsigned char *out,
                               const unsigned char *in, size_t len)
{
    if (AESNI_CAPABLE) {
        return cipher_hw_aesni_ecb(ctx, out, in, len);
    } else {
        return cipher_hw_ace_ecb(ctx, out, in, len);
    }
}

static int cipher_hw_x86_cbc(PROV_CIPHER_CTX *ctx, unsigned char *out,
                               const unsigned char *in, size_t len)
{
    if (ACE_CAPABLE) {
        return cipher_hw_ace_cbc(ctx, out, in, len);
    } else {
        return cipher_hw_aesni_cbc(ctx, out, in, len);
    }
}

static int cipher_hw_x86_ctr(PROV_CIPHER_CTX *ctx, unsigned char *out,
                               const unsigned char *in, size_t len)
{
    if (AESNI_CAPABLE) {
        return ossl_cipher_hw_generic_ctr(ctx, out, in, len);
    } else {
        return cipher_hw_ace_ctr(ctx, out, in, len);
    }
}

static int cipher_hw_x86_cfb128(PROV_CIPHER_CTX *ctx, unsigned char *out,
                               const unsigned char *in, size_t len)
{
    if (ACE_CAPABLE) {
        return cipher_hw_ace_cfb128(ctx, out, in, len);
    } else {
        return ossl_cipher_hw_generic_cfb128(ctx, out, in, len);
    }
}

static int cipher_hw_x86_ofb128(PROV_CIPHER_CTX *ctx, unsigned char *out,
                               const unsigned char *in, size_t len)
{
    if (ACE_CAPABLE) {
        return cipher_hw_ace_ofb128(ctx, out, in, len);
    } else {
        return ossl_cipher_hw_generic_ofb128(ctx, out, in, len);
    }
}

#define PROV_CIPHER_HW_declare(mode)                                           \
static const PROV_CIPHER_HW x86_##mode = {                                     \
    cipher_hw_x86_initkey,                                                     \
    cipher_hw_x86_##mode,                                                      \
    cipher_hw_aes_copyctx                                                      \
};
#define PROV_CIPHER_HW_select(mode)                                            \
if (AESNI_CAPABLE || ACE_CAPABLE )                                             \
    return &x86_##mode;
