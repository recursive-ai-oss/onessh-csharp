# Test data

Keys, certificates and signatures generated for the tests. They protect nothing and must never be used anywhere else.

- `server/`: public keys and user certificates made by `server/generate.sh`; the private keys are deleted by the script.
- `auth/`: made by `tools/make-auth-fixtures.sh` with `ssh-keygen`; the release used is in `auth/generator-version.txt`.
