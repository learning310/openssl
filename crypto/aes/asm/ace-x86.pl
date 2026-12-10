#! /usr/bin/env perl
# Copyright 2009-2020 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

$0 =~ m/(.*[\/\\])[^\/\\]+$/; $dir=$1;
push(@INC,"${dir}","${dir}../../perlasm");
require "x86asm.pl";

$output = pop and open STDOUT,">$output";

&asm_init($ARGV[0]);


# void ace_ecb_encrypt(unsigned char *out, const unsigned char *in,
#                      const AES_KEY *key, size_t len, u32 *ctl);
&function_begin("ace_ecb_encrypt");
	&mov	("edi",&wparam(0));
	&mov	("esi",&wparam(1));
	&mov	("ebx",&wparam(2));
	&mov	("ecx",&wparam(3));
	&mov	("edx",&wparam(4));
	&data_byte(0xf3,0x0f,0xa7,0xc8);

&function_end("ace_ecb_encrypt");

# void ace_cbc_encrypt(unsigned char *out, const unsigned char *in,
#                      const AES_KEY *key, size_t len, unsigned char *ivec, u32 *ctl);
&function_begin("ace_cbc_encrypt");
	&mov	("edi",&wparam(0));
	&mov	("esi",&wparam(1));
	&mov	("ebx",&wparam(2));
	&mov	("ecx",&wparam(3));
	&mov	("eax",&wparam(4));
	&mov	("edx",&wparam(5));
	&data_byte(0xf3,0x0f,0xa7,0xd0);

&function_end("ace_cbc_encrypt");

# void ace_ctr_encrypt(unsigned char *out, const unsigned char *in,
#                      const AES_KEY *key, size_t len, unsigned char *ivec, u32 *ctl);
&function_begin("ace_ctr_encrypt");
	&mov	("edi",&wparam(0));
	&mov	("esi",&wparam(1));
	&mov	("ebx",&wparam(2));
	&mov	("ecx",&wparam(3));
	&mov	("eax",&wparam(4));
	&mov	("edx",&wparam(5));
	&data_byte(0xf3,0x0f,0xa7,0xd8);

&function_end("ace_ctr_encrypt");


# void ace_cfb_encrypt(unsigned char *out, const unsigned char *in,
#                      const AES_KEY *key, size_t len, unsigned char *ivec, u32 *ctl);
&function_begin("ace_cfb_encrypt");
	&mov	("edi",&wparam(0));
	&mov	("esi",&wparam(1));
	&mov	("ebx",&wparam(2));
	&mov	("ecx",&wparam(3));
	&mov	("eax",&wparam(4));
	&mov	("edx",&wparam(5));
	&data_byte(0xf3,0x0f,0xa7,0xe0);

&function_end("ace_cfb_encrypt");


# void ace_ofb_encrypt(unsigned char *out, const unsigned char *in,
#                      const AES_KEY *key, size_t len, unsigned char *ivec, u32 *ctl);
&function_begin("ace_ofb_encrypt");
	&mov	("edi",&wparam(0));
	&mov	("esi",&wparam(1));
	&mov	("ebx",&wparam(2));
	&mov	("ecx",&wparam(3));
	&mov	("eax",&wparam(4));
	&mov	("edx",&wparam(5));
	&data_byte(0xf3,0x0f,0xa7,0xe8);

&function_end("ace_ofb_encrypt");

# void ace_encrypt(const unsigned char in[16],
#                  unsigned char out[16], const void *key);
&function_begin("ace_encrypt");
	&mov	("esi",&wparam(0));
	&mov	("edi",&wparam(1));
	&mov	("ebx",&wparam(2));
	&mov	("ecx",1);
	&push	(10);
	&mov	("edx", "esp");
	&data_byte(0xf3,0x0f,0xa7,0xc8);
	&pop	("eax");
&function_end("ace_encrypt");

&asm_finish();

close STDOUT or die "error closing STDOUT: $!";