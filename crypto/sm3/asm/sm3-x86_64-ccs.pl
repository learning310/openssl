#! /usr/bin/env perl
# Copyright 2021-2024 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html
#
# This module implements support for Zhaoxin SM3 instructions

$output = $#ARGV >= 0 && $ARGV[$#ARGV] =~ m|\.\w+$| ? pop : undef;
$flavour = $#ARGV >= 0 && $ARGV[0] !~ m|\.| ? shift : undef;

$0 =~ m/(.*[\/\\])[^\/\\]+$/; $dir=$1;
( $xlate="${dir}x86_64-xlate.pl" and -f $xlate ) or
( $xlate="${dir}../../../crypto/perlasm/x86_64-xlate.pl" and -f $xlate) or
die "can't locate x86_64-xlate.pl";

open OUT,"| \"$^X\" \"$xlate\" $flavour \"$output\"";
*STDOUT=*OUT;

$code=".text\n";

# void ossl_hwsm3_block_data_order(SM3_CTX *c, const void *p, size_t num);
# c = %rdi, p=%rsi, num=%rdx
{
$code .= <<___;
.align 16
.globl ossl_hwsm3_block_data_order
.type ossl_hwsm3_block_data_order,\@function
ossl_hwsm3_block_data_order:
    push %rbx   # save rbx

    mov \$8,%r8
    mov %rdi,%r9
.Lbswap_loop_before:
    mov	(%r9),%eax
    bswap	%eax
    mov	%eax,(%r9)
    lea	4(%r9),%r9
    sub	\$1,%r8
    jnz	.Lbswap_loop_before

    mov \$0x20,%rbx
    mov \$-1,%rax
    mov %rdx,%rcx

    .byte   0xf3,0x0f,0xa6,0xe8

    mov \$8,%r8
    mov %rdi,%r9
.Lbswap_loop_after:
    mov	(%r9),%eax
    bswap	%eax
    mov	%eax,(%r9)
    lea	4(%r9),%r9
    sub	\$1,%r8
    jnz	.Lbswap_loop_after

    pop %rbx        #restore rbx
    ret

.size ossl_hwsm3_block_data_order,.-ossl_hwsm3_block_data_order
___
}

print $code;
close STDOUT or die "error closing STDOUT: $!";
