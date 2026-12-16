#!/bin/bash
# QuantumVault demo. First start the vault in another terminal:
#   cd ~/quantumvault/fuse-vault && cargo run -- mount /tmp/vault_mount
# (it asks for the master password)

MOUNT=/tmp/vault_mount
STORE=$HOME/vault_store

if ! mountpoint -q "$MOUNT"; then
    echo "Vault is not mounted. Start it in another terminal first (see the top of this script)."
    exit 1
fi

echo "=== 1. Write a file into the vault ==="
echo "top secret: safe even against quantum computers" > "$MOUNT/demo.txt"

echo
echo "=== 2. Read it back from inside the vault (plain text expected) ==="
cat "$MOUNT/demo.txt"

echo
echo "=== 3. The encrypted file on disk (about 28 bytes bigger than the text) ==="
ls -l "$STORE/demo.txt.enc"

echo
echo "=== 4. The signature file on disk (ML-DSA signature, about 3 KB) ==="
ls -l "$STORE/demo.txt.sig"

echo
echo "=== 5. What the disk file really contains (random bytes expected) ==="
xxd "$STORE/demo.txt.enc" | head -5

echo
echo "=== 6. How many times is 'top secret' found on disk? (0 expected) ==="
grep -c "top secret" "$STORE/demo.txt.enc"

echo
echo "=== 7. Try to open it with OpenSSL without the real key (must fail) ==="
if openssl enc -d -aes-256-gcm -in "$STORE/demo.txt.enc" -pass pass:guess 2>/dev/null | grep -q "top secret"; then
    echo "It opened (this should not happen)"
else
    echo "Not opened. Without the real key the file cannot be read."
fi

echo
echo "=== 8. Vault listing from the command-line tool ==="
(cd "$(dirname "$0")/fuse-vault" && cargo run -q -- list)

echo
echo "=== 9. Clean up the demo file ==="
rm "$MOUNT/demo.txt"
echo "Done."