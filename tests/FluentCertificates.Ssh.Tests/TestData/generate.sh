#!/bin/sh
# Regenerates the certificate fixtures with ssh-keygen. Run from this directory. Only public keys and
# certificates are kept; the private keys are deleted. The checked-in fixtures came from OpenSSH_10.2p1.
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

key() {
    case "$1" in
        rsa) ssh-keygen -q -t rsa -b 3072 -N '' -C "$2" -f "$work/$3" ;;
        p256) ssh-keygen -q -t ecdsa -b 256 -N '' -C "$2" -f "$work/$3" ;;
        p384) ssh-keygen -q -t ecdsa -b 384 -N '' -C "$2" -f "$work/$3" ;;
        p521) ssh-keygen -q -t ecdsa -b 521 -N '' -C "$2" -f "$work/$3" ;;
        ed25519) ssh-keygen -q -t ed25519 -N '' -C "$2" -f "$work/$3" ;;
    esac
}

for type in rsa p256 p384 p521 ed25519; do
    key "$type" "ca $type" "ca_$type"
    key "$type" "subject $type" "subject_$type"
    cp "$work/ca_$type.pub" "ca_$type.pub"
    cp "$work/subject_$type.pub" "subject_$type.pub"
done

user() {
    ssh-keygen -q -s "$work/ca_$2" $3 -I "alice@example" -n alice,bob -z 42 \
        -V 20260101000000Z:20270101000000Z \
        -O clear -O force-command=/bin/true -O source-address=10.0.0.0/8 -O critical:verify-required \
        -O extension:permit-pty -O extension:permit-X11-forwarding -O extension:custom@example.com=value \
        "$work/subject_$1.pub"
    cp "$work/subject_$1-cert.pub" "$4"
}

# Each key type appears once as the subject and once as the CA
user ed25519 rsa "" user_ed25519_by_rsa-cert.pub
user rsa p256 "" user_rsa_by_p256-cert.pub
user p256 p384 "" user_p256_by_p384-cert.pub
user p384 p521 "" user_p384_by_p521-cert.pub
user p521 ed25519 "" user_p521_by_ed25519-cert.pub
user ed25519 rsa "-t rsa-sha2-256" user_ed25519_by_rsa_sha256-cert.pub
user ed25519 rsa "-t ssh-rsa" user_ed25519_by_rsa_sha1-cert.pub

ssh-keygen -q -s "$work/ca_ed25519" -h -I "host key" -n host.example -V always:forever "$work/subject_p256.pub"
cp "$work/subject_p256-cert.pub" host_p256_by_ed25519-cert.pub
