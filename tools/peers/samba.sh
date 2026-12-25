#!/bin/sh
# Runs a Samba Active Directory domain controller from the published container image, pinned by digest, and prepares what a
# Kerberos login against it needs: a krb5.conf, a ticket for a test user and a keytab for host/localhost.
#
#   tools/peers/samba.sh DIR [NAME]      # start, and write DIR/krb5.conf, DIR/ccache, DIR/keytab
#   docker rm -f NAME && docker network rm NAME    # stop
#
# Needs Docker and the MIT Kerberos kinit (KINIT names it when it is not on PATH; kerberos.sh unpacks one). The controller listens
# only on a Docker network of its own, without a route out. The realm, the accounts and their passwords are test values that live as long as
# the container.
set -eu

# Release v0.10; the registry deletes untagged builds, so pin the digest of a release.
image=quay.io/samba.org/samba-ad-server@sha256:325a5eca5b6094748572b041c8e74c76f32d0f896374796d31fe6e0592745b17
realm=ONESSH.TEST
password=Interop-Test-Pass-1

directory=${1:?usage: samba.sh DIR [NAME]}
name=${2:-interop-samba}
mkdir -p "$directory"
directory=$(cd "$directory" && pwd)
chmod 700 "$directory"
user=$(id -un)

docker network create --internal "$name" > /dev/null
docker run -d --name "$name" --network "$name" --hostname dc1 --entrypoint sleep "$image" infinity > /dev/null
# Without the privilege to write security attributes, Samba keeps them in a database of its own (xattr_tdb).
docker exec "$name" sh -c "rm -f /etc/samba/smb.conf && samba-tool domain provision --realm=$realm --domain=ONESSH \
    --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass=$password \
    --option='vfs objects=dfs_samba4 acl_xattr xattr_tdb' > /tmp/provision.log 2>&1" \
    || { docker exec "$name" tail -20 /tmp/provision.log; exit 1; }
docker exec "$name" sh -c "samba-tool user create '$user' $password > /dev/null \
    && samba-tool user create sshhost $password > /dev/null \
    && samba-tool spn add host/localhost sshhost > /dev/null \
    && samba-tool domain exportkeytab /tmp/keytab --principal=host/localhost@$realm > /dev/null"
# This image runs an MIT KDC inside Samba, which needs the default realm in the system file of the container.
docker exec "$name" cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
docker exec -d "$name" samba -F --no-process-group
docker cp "$name:/tmp/keytab" "$directory/keytab"
address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name")

cat > "$directory/krb5.conf" <<EOF
[libdefaults]
    default_realm = $realm
    dns_lookup_kdc = false
    dns_lookup_realm = false
    dns_canonicalize_hostname = false
    qualify_shortname = ""
    rdns = false

[realms]
    $realm = {
        kdc = $address:88
    }

[domain_realm]
    localhost = $realm
EOF

attempt=0
until printf '%s\n' "$password" | KRB5_CONFIG="$directory/krb5.conf" "${KINIT:-kinit}" -c "$directory/ccache" "$user@$realm" > "$directory/kinit.log" 2>&1; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 30 ] || { cat "$directory/kinit.log"; exit 1; }
    sleep 1
done
echo "KRB5_CONFIG=$directory/krb5.conf KRB5CCNAME=$directory/ccache KRB5_KTNAME=$directory/keytab"
