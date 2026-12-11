#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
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

# GMI SM2 instruction register contract:
#   eax = input, ebx = key, ecx = inlen/outlen, edx = cword/status,
#   esi = scratch, edi = output
# function_begin()/function_end() already preserve ebx/ebp/esi/edi.
#
# All wrappers return the raw status word from the instruction in eax and
# write the returned length through the trailing size_t * argument.  The
# interpretation of the status bits lives in sm2_gmi.c.

# int ossl_gmi_sm2_encrypt(const unsigned char *msg, size_t msg_len,
#                          const unsigned char *pubkey, const void *scratch,
#                          unsigned char *out, size_t *out_len);
&function_begin("ossl_gmi_sm2_encrypt");
	&mov	("eax", &wparam(0));	# msg
	&mov	("ecx", &wparam(1));	# msg_len
	&mov	("ebx", &wparam(2));	# pubkey
	&mov	("esi", &wparam(3));	# scratch
	&mov	("edi", &wparam(4));	# out
	&mov	("edx", 0x1);		# cword = SM2 encrypt
	&data_byte(0xf2,0x0f,0xa6,0xc0);
	&mov	("edi", &wparam(5));	# &out_len
	&mov	(&DWP(0,"edi"), "ecx");	# *out_len = returned length
	&mov	("eax", "edx");		# return status
&function_end("ossl_gmi_sm2_encrypt");

# int ossl_gmi_sm2_decrypt(const unsigned char *ct, size_t ct_len,
#                          const unsigned char *privkey, const void *scratch,
#                          unsigned char *out, size_t *out_len);
&function_begin("ossl_gmi_sm2_decrypt");
	&mov	("eax", &wparam(0));	# ciphertext
	&mov	("ecx", &wparam(1));	# ct_len
	&mov	("ebx", &wparam(2));	# private key
	&mov	("esi", &wparam(3));	# scratch
	&mov	("edi", &wparam(4));	# out
	&mov	("edx", 0x2);		# cword = SM2 decrypt
	&data_byte(0xf2,0x0f,0xa6,0xc0);
	&mov	("edi", &wparam(5));	# &out_len
	&mov	(&DWP(0,"edi"), "ecx");	# *out_len = returned length
	&mov	("eax", "edx");		# return status
&function_end("ossl_gmi_sm2_decrypt");

# int ossl_gmi_sm2_sign(const unsigned char *dgst,
#                       const unsigned char *privkey, const void *scratch,
#                       unsigned char *sig, size_t *sig_len);
&function_begin("ossl_gmi_sm2_sign");
	&mov	("eax", &wparam(0));	# digest
	&mov	("ebx", &wparam(1));	# private key
	&mov	("esi", &wparam(2));	# scratch
	&mov	("edi", &wparam(3));	# signature output
	&mov	("edx", 0x4);		# cword = SM2 sign
	&data_byte(0xf2,0x0f,0xa6,0xc0);
	&mov	("edi", &wparam(4));	# &sig_len
	&mov	(&DWP(0,"edi"), "ecx");	# *sig_len = returned length
	&mov	("eax", "edx");		# return status
&function_end("ossl_gmi_sm2_sign");

# int ossl_gmi_sm2_verify(const unsigned char *dgst,
#                         const unsigned char *pubkey,
#                         const unsigned char *sig, const void *scratch);
&function_begin("ossl_gmi_sm2_verify");
	&mov	("eax", &wparam(0));	# digest
	&mov	("ebx", &wparam(1));	# public key
	&mov	("edi", &wparam(2));	# signature
	&mov	("esi", &wparam(3));	# scratch
	&mov	("edx", 0x8);		# cword = SM2 verify
	&data_byte(0xf2,0x0f,0xa6,0xc0);
	&mov	("eax", "ecx");		# return verification result
&function_end("ossl_gmi_sm2_verify");

&asm_finish();

close STDOUT or die "error closing STDOUT: $!";
