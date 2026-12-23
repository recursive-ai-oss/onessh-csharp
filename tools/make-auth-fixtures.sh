#!/bin/sh
# Regenerates testdata/auth with ssh-keygen. These keys exist only for the tests: never use them anywhere else.
set -eu
dir=$(cd "$(dirname "$0")/../testdata/auth" && pwd)
cd "$dir"
rm -f test_* message.txt
printf 'OneSsh authentication test message\n' > message.txt
ssh-keygen -q -t ed25519 -N '' -C test-key -f test_ed25519
ssh-keygen -q -t ed25519 -N 'test passphrase' -a 4 -C test-key -f test_ed25519_encrypted
for bits in 256 384 521; do ssh-keygen -q -t ecdsa -b $bits -N '' -C test-key -f test_ecdsa$bits; done
ssh-keygen -q -t rsa -b 2048 -N '' -C test-key -f test_rsa
ssh-keygen -q -t ed25519 -N '' -C test-ca -f test_ca
ssh-keygen -q -s test_ca -I test-certificate -n alice -V always:forever test_ed25519.pub
# SSHSIG signatures made by ssh-keygen, to check signature blobs against OpenSSH's.
for key in ed25519 ecdsa256 ecdsa384 ecdsa521 rsa; do
  ssh-keygen -q -Y sign -n file -f test_$key < message.txt > test_$key.sshsig
done
rm -f test_ca test_ed25519_encrypted.pub test_ecdsa*.pub test_rsa.pub
ssh -V 2> generator-version.txt
