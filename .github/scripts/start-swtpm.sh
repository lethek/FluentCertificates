#!/usr/bin/env bash
# Starts a software TPM holding one RSA and one ECDSA signing key, for TpmKeyTests.
# Needs the swtpm, tpm2-tools and tpm2-openssl packages. Source it to get the variables in the current
# shell; in GitHub Actions they are also written to GITHUB_ENV.

dir=$(mktemp -d)
swtpm socket --tpm2 --tpmstate dir="$dir" --ctrl type=tcp,port=2322 --server type=tcp,port=2321 \
    --flags not-need-init,startup-clear --pid file="$dir/pid" --daemon || return 1

export TPM2TOOLS_TCTI=swtpm:port=2321
export TPM2OPENSSL_TCTI=swtpm:port=2321
export FLUENTCERT_TPM_RSA_HANDLE=0x81000001
export FLUENTCERT_TPM_ECDSA_HANDLE=0x81000002

# Without a resource manager, transient objects stay loaded until flushed and swtpm runs out of room
tpm2_createprimary -Q -C o -c "$dir/primary.ctx" || return 1
tpm2_flushcontext -t || return 1
for key in "rsa2048 $FLUENTCERT_TPM_RSA_HANDLE" "ecc384:ecdsa-sha384 $FLUENTCERT_TPM_ECDSA_HANDLE"; do
    read -r algorithm handle <<< "$key"
    tpm2_create -Q -C "$dir/primary.ctx" -G "$algorithm" -u "$dir/key.pub" -r "$dir/key.priv" || return 1
    tpm2_flushcontext -t || return 1
    tpm2_load -Q -C "$dir/primary.ctx" -u "$dir/key.pub" -r "$dir/key.priv" -c "$dir/key.ctx" || return 1
    tpm2_evictcontrol -Q -C o -c "$dir/key.ctx" "$handle" || return 1
    tpm2_flushcontext -t || return 1
done

if [ -n "${GITHUB_ENV:-}" ]; then
    env | grep -E '^(TPM2OPENSSL_TCTI|FLUENTCERT_TPM_(RSA|ECDSA)_HANDLE)=' >> "$GITHUB_ENV"
fi
