#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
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

# GMI SM2 instruction register contract (as used by the vendor reference
# implementation):
#   rax = input, rbx = key, rcx = inlen/outlen, rdx = cword/status,
#   rsi = scratch, rdi = output
# It is assumed not to clobber r8-r15, and not to touch rsp.
#
# All wrappers return the raw status word from the instruction in eax and
# write the returned length through the trailing size_t * argument.  The
# interpretation of the status bits lives in sm2_gmi.c.

# int ossl_gmi_sm2_encrypt(const unsigned char *msg, size_t msg_len,
#                          const unsigned char *pubkey, const void *scratch,
#                          unsigned char *out, size_t *out_len);
# SysV: rdi=msg, rsi=msg_len, rdx=pubkey, rcx=scratch, r8=out, r9=out_len
{
$code .= <<___;
.align 16
.globl ossl_gmi_sm2_encrypt
.type ossl_gmi_sm2_encrypt,\@function
ossl_gmi_sm2_encrypt:
	push	%rbx
	push	%r9			# save &out_len across the instruction
	mov	%rdi,%rax		# rax = msg
	mov	%rdx,%rbx		# rbx = pubkey
	mov	%rsi,%r10		# r10 = msg_len
	mov	%rcx,%rsi		# rsi = scratch
	mov	%r8,%rdi		# rdi = out
	mov	%r10,%rcx		# rcx = msg_len
	mov	\$0x1,%edx		# cword = SM2 encrypt
	.byte	0xf2,0x0f,0xa6,0xc0
	mov	(%rsp),%r10		# r10 = &out_len
	mov	%rcx,(%r10)		# *out_len = returned length
	mov	%rdx,%rax		# return status
	pop	%r9
	pop	%rbx
	ret
.size ossl_gmi_sm2_encrypt,.-ossl_gmi_sm2_encrypt
___
}

# int ossl_gmi_sm2_decrypt(const unsigned char *ct, size_t ct_len,
#                          const unsigned char *privkey, const void *scratch,
#                          unsigned char *out, size_t *out_len);
# SysV: rdi=ct, rsi=ct_len, rdx=privkey, rcx=scratch, r8=out, r9=out_len
{
$code .= <<___;
.align 16
.globl ossl_gmi_sm2_decrypt
.type ossl_gmi_sm2_decrypt,\@function
ossl_gmi_sm2_decrypt:
	push	%rbx
	push	%r9			# save &out_len across the instruction
	mov	%rdi,%rax		# rax = ciphertext
	mov	%rdx,%rbx		# rbx = private key
	mov	%rsi,%r10		# r10 = ct_len
	mov	%rcx,%rsi		# rsi = scratch
	mov	%r8,%rdi		# rdi = out
	mov	%r10,%rcx		# rcx = ct_len
	mov	\$0x2,%edx		# cword = SM2 decrypt
	.byte	0xf2,0x0f,0xa6,0xc0
	mov	(%rsp),%r10		# r10 = &out_len
	mov	%rcx,(%r10)		# *out_len = returned length
	mov	%rdx,%rax		# return status
	pop	%r9
	pop	%rbx
	ret
.size ossl_gmi_sm2_decrypt,.-ossl_gmi_sm2_decrypt
___
}

# int ossl_gmi_sm2_sign(const unsigned char *dgst,
#                       const unsigned char *privkey, const void *scratch,
#                       unsigned char *sig, size_t *sig_len);
# SysV: rdi=dgst, rsi=privkey, rdx=scratch, rcx=sig, r8=sig_len
{
$code .= <<___;
.align 16
.globl ossl_gmi_sm2_sign
.type ossl_gmi_sm2_sign,\@function
ossl_gmi_sm2_sign:
	push	%rbx
	push	%r8			# save &sig_len across the instruction
	mov	%rdi,%rax		# rax = digest
	mov	%rsi,%rbx		# rbx = private key
	mov	%rdx,%rsi		# rsi = scratch
	mov	%rcx,%rdi		# rdi = signature output
	mov	\$0x4,%edx		# cword = SM2 sign
	.byte	0xf2,0x0f,0xa6,0xc0
	mov	(%rsp),%r10		# r10 = &sig_len
	mov	%rcx,(%r10)		# *sig_len = returned length
	mov	%rdx,%rax		# return status
	pop	%r8
	pop	%rbx
	ret
.size ossl_gmi_sm2_sign,.-ossl_gmi_sm2_sign
___
}

# int ossl_gmi_sm2_verify(const unsigned char *dgst,
#                         const unsigned char *pubkey,
#                         const unsigned char *sig, const void *scratch);
# SysV: rdi=dgst, rsi=pubkey, rdx=sig, rcx=scratch
{
$code .= <<___;
.align 16
.globl ossl_gmi_sm2_verify
.type ossl_gmi_sm2_verify,\@function
ossl_gmi_sm2_verify:
	push	%rbx
	mov	%rdi,%rax		# rax = digest
	mov	%rsi,%rbx		# rbx = public key
	mov	%rdx,%rdi		# rdi = signature
	mov	%rcx,%rsi		# rsi = scratch
	mov	\$0x8,%edx		# cword = SM2 verify
	.byte	0xf2,0x0f,0xa6,0xc0
	mov	%rcx,%rax		# return verification result
	pop	%rbx
	ret
.size ossl_gmi_sm2_verify,.-ossl_gmi_sm2_verify
___
}

print $code;
close STDOUT or die "error closing STDOUT: $!";
