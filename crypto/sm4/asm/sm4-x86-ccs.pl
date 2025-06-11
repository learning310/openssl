#! /usr/bin/env perl
# Copyright 2021-2024 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html
#
# This module implements support for Zhaoxin SM4 instructions

$0 =~ m/(.*[\/\\])[^\/\\]+$/; $dir=$1;
push(@INC,"${dir}","${dir}../../perlasm");
require "x86asm.pl";

$output = pop and open STDOUT,">$output";

&asm_init($ARGV[0]);


# void ccs_mode_encrypt(unsigned char *out, const unsigned char *in,
#                      const SM4_KEY *key, size_t len, unsigned char *ivec, u32 ctl);
&function_begin("ccs_mode_encrypt");
    &mov	("edi",&wparam(0));
    &mov	("esi",&wparam(1));
    &mov	("ebx",&wparam(2));
    &mov	("ecx",&wparam(3));
    &mov	("edx",&wparam(4));
    &mov	("eax",&wparam(5));
    &data_byte(0xf3,0x0f,0xa7,0xf0);
&function_end("ccs_mode_encrypt");


&asm_finish();

close STDOUT or die "error closing STDOUT: $!";
