#! /usr/bin/env perl
# Copyright 2021-2024 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html
#
# This module implements support for Zhaoxin SM3 instructions

$0 =~ m/(.*[\/\\])[^\/\\]+$/; $dir=$1;
push(@INC,"${dir}","${dir}../../perlasm");
require "x86asm.pl";

$output = pop and open STDOUT,">$output";

&asm_init($ARGV[0]);


# void ossl_hwsm3_block_data_order(SM3_CTX *c, const void *p, size_t num);
&function_begin("ossl_hwsm3_block_data_order");
    &mov	("edx",&wparam(0));
    &mov	("ecx",8);
&set_label("bswap_loop_before");
    &mov	("eax",&DWP(0,"edx"));
    &bswap	("eax");
    &mov	(&DWP(0,"edx"),"eax");
    &lea	("edx",&DWP(4,"edx"));
    &sub	("ecx",1);
    &jnz	(&label("bswap_loop_before"));

    &mov	("ebx",0x20);
    &mov	("eax",-1);
    &mov	("edi",&wparam(0));
    &mov	("esi",&wparam(1));
    &mov	("ecx",&wparam(2));
    &data_byte(0xf3,0x0f,0xa6,0xe8);

    &mov	("edx",&wparam(0));
    &mov	("ecx",8);
&set_label("bswap_loop_after");
    &mov	("eax",&DWP(0,"edx"));
    &bswap	("eax");
    &mov	(&DWP(0,"edx"),"eax");
    &lea	("edx",&DWP(4,"edx"));
    &sub	("ecx",1);
    &jnz	(&label("bswap_loop_after"));
&function_end("ossl_hwsm3_block_data_order");


&asm_finish();

close STDOUT or die "error closing STDOUT: $!";
