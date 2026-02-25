#!/bin/bash
set -e

# Generate TLS cert signed by Complement CA (if available)
if [ -f /complement/ca/ca.crt ] && [ -f /complement/ca/ca.key ]; then
    openssl genrsa -out /var/lib/matrix-server/server.key 2048
    openssl req -new -key /var/lib/matrix-server/server.key \
        -out /var/lib/matrix-server/server.csr -subj "/CN=${SERVER_NAME}"
    openssl x509 -req -in /var/lib/matrix-server/server.csr \
        -CA /complement/ca/ca.crt -CAkey /complement/ca/ca.key \
        -CAcreateserial -out /var/lib/matrix-server/server.crt -days 365

    # Trust the Complement CA for outgoing federation requests
    cp /complement/ca/ca.crt /usr/local/share/ca-certificates/complement.crt
    update-ca-certificates
fi

# Initialize Irmin git store
mkdir -p /tmp/ocaml-matrix/
cd /tmp/ocaml-matrix/
git init
touch root
git add root
git commit -m "init"
cd /var/lib/matrix-server/

# Generate server signing key (ED25519)
openssl genpkey -algorithm Ed25519 -out /var/lib/matrix-server/key

# Start server
exec matrix-ci-server-bin "$SERVER_NAME" "foo,/var/lib/matrix-server/key"
