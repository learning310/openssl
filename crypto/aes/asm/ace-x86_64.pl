#! /usr/bin/env perl
# Copyright 2009-2020 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

$output = $#ARGV >= 0 && $ARGV[$#ARGV] =~ m|\.\w+$| ? pop : undef;
$flavour = $#ARGV >= 0 && $ARGV[0] !~ m|\.| ? shift : undef;

$0 =~ m/(.*[\/\\])[^\/\\]+$/; $dir=$1;
( $xlate="${dir}x86_64-xlate.pl" and -f $xlate ) or
( $xlate="${dir}../../../crypto/perlasm/x86_64-xlate.pl" and -f $xlate) or
die "can't locate x86_64-xlate.pl";

open OUT,"| \"$^X\" \"$xlate\" $flavour \"$output\"";
*STDOUT=*OUT;

$code=".text\n";


# void ace_ecb_encrypt(unsigned char *out, const unsigned char *in,
#                      const AES_KEY *key, size_t len, u32 *ctl);
# in=%rdi, out=%rsi, key=%rdx, len=%rcx, ctl=%r8
{
$code .= <<___;
.align 16
.globl ace_ecb_encrypt
.type ace_ecb_encrypt,\@function
ace_ecb_encrypt:
    push %rbx   # save rbx

    mov %rdx,%rbx
    mov %r8,%rdx

    .byte   0xf3,0x0f,0xa7,0xc8

    pop %rbx        #restore rbx
    ret

.size ace_ecb_encrypt,.-ace_ecb_encrypt
___
}

# void ace_cbc_encrypt(unsigned char *out, const unsigned char *in,
#                      const AES_KEY *key, size_t len, unsigned char *ivec, u32 *ctl);
# out=%rdi, in=%rsi, key=%rdx, len=%rcx, ivec=%r8, ctl=%r9
{
$code .= <<___;
.align 16
.globl ace_cbc_encrypt
.type ace_cbc_encrypt,\@function
ace_cbc_encrypt:
    push %rbx   # save rbx

    mov %rdx,%rbx
    mov %r8,%rax
    mov %r9,%rdx

    .byte   0xf3,0x0f,0xa7,0xd0

    pop %rbx        #restore rbx
    ret

.size ace_cbc_encrypt,.-ace_cbc_encrypt
___
}

# void ace_ctr_encrypt(unsigned char *out, const unsigned char *in,
#                      const AES_KEY *key, size_t len, unsigned char *ivec, u32 *ctl);
# out=%rdi, in=%rsi, key=%rdx, len=%rcx, ivec=%r8, ctl=%r9
{
$code .= <<___;
.align 16
.globl ace_ctr_encrypt
.type ace_ctr_encrypt,\@function
ace_ctr_encrypt:
    push %rbx   # save rbx

    mov %rdx,%rbx
    mov %r8,%rax
    mov %r9,%rdx

    .byte   0xf3,0x0f,0xa7,0xd8

    pop %rbx        #restore rbx
    ret

.size ace_ctr_encrypt,.-ace_ctr_encrypt
___
}


# void ace_cfb_encrypt(unsigned char *out, const unsigned char *in,
#                      const AES_KEY *key, size_t len, unsigned char *ivec, u32 *ctl);
# out=%rdi, in=%rsi, key=%rdx, len=%rcx, ivec=%r8, ctl=%r9
{
$code .= <<___;
.align 16
.globl ace_cfb_encrypt
.type ace_cfb_encrypt,\@function
ace_cfb_encrypt:
    push %rbx   # save rbx

    mov %rdx,%rbx
    mov %r8,%rax
    mov %r9,%rdx

    .byte   0xf3,0x0f,0xa7,0xe0

    pop %rbx        #restore rbx
    ret

.size ace_cfb_encrypt,.-ace_cfb_encrypt
___
}

# void ace_ofb_encrypt(unsigned char *out, const unsigned char *in,
#                      const AES_KEY *key, size_t len, unsigned char *ivec, u32 *ctl);
# out=%rdi, in=%rsi, key=%rdx, len=%rcx, ivec=%r8, ctl=%r9
{
$code .= <<___;
.align 16
.globl ace_ofb_encrypt
.type ace_ofb_encrypt,\@function
ace_ofb_encrypt:
    push %rbx   # save rbx

    mov %rdx,%rbx
    mov %r8,%rax
    mov %r9,%rdx

    .byte   0xf3,0x0f,0xa7,0xe8

    pop %rbx        #restore rbx
    ret

.size ace_ofb_encrypt,.-ace_ofb_encrypt
___
}

# void ace_encrypt(const unsigned char in[16],
#                  unsigned char out[16], const void *key);
# in = %rdi, out=%rsi, key=%rdx
{
$code .= <<___;
.align 16
.globl ace_encrypt
.type ace_encrypt,\@function
ace_encrypt:
    push %rbx   # save rbx
    push %rdi
    push %rsi
    push \$0xa

    mov %rdx,%rbx
    mov \$0x1,%rcx
    mov %rsp,%rdx
    mov 8(%rsp),%rdi
    mov 16(%rsp),%rsi

    .byte   0xf3,0x0f,0xa7,0xc8 #xcryptecb

    pop %rax
    pop %rsi
    pop %rdi
    pop %rbx        #restore rbx
    ret
.size ace_encrypt,.-ace_encrypt
___
}

print $code;

close STDOUT or die "error closing STDOUT: $!";