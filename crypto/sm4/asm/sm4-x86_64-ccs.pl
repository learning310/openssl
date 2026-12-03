#! /usr/bin/env perl
# Copyright 2021-2024 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html
#
# This module implements support for Zhaoxin SM4 instructions

$output = $#ARGV >= 0 && $ARGV[$#ARGV] =~ m|\.\w+$| ? pop : undef;
$flavour = $#ARGV >= 0 && $ARGV[0] !~ m|\.| ? shift : undef;

$0 =~ m/(.*[\/\\])[^\/\\]+$/; $dir=$1;
( $xlate="${dir}x86_64-xlate.pl" and -f $xlate ) or
( $xlate="${dir}../../../crypto/perlasm/x86_64-xlate.pl" and -f $xlate) or
die "can't locate x86_64-xlate.pl";

open OUT,"| \"$^X\" \"$xlate\" $flavour \"$output\"";
*STDOUT=*OUT;

$code=".text\n";


# void ccs_mode_encrypt(unsigned char *out, const unsigned char *in,
#                      const SM4_KEY *key, size_t len, unsigned char *ivec, u32 ctl);
# out = %rdi, in=%rsi, key=%rdx, len=%rcx, ivec=%r8, ctl=%r9
{
$code .= <<___;
.align 16
.globl ccs_mode_encrypt
.type ccs_mode_encrypt,\@function
ccs_mode_encrypt:
    push %rbx   # save rbx

    mov %rdx,%rbx
    mov %r8,%rdx
    mov %r9,%rax


    .byte   0xf3,0x0f,0xa7,0xf0

    pop %rbx        #restore rbx
    ret

.size ccs_mode_encrypt,.-ccs_mode_encrypt
___
}


print $code;
close STDOUT or die "error closing STDOUT: $!";
