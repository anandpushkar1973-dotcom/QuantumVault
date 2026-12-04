#!/bin/bash
# QuantumVault demo. Pehle doosre terminal mein vault chalu rakho:
#   cd ~/quantumvault/fuse-vault && cargo run -- /tmp/vault_mount

MOUNT=/tmp/vault_mount
STORE=$HOME/vault_store

if ! mountpoint -q "$MOUNT"; then
    echo "Vault mount nahi hai. Pehle doosre terminal mein cargo run chalao."
    exit 1
fi

echo "=== 1. Vault mein file likho ==="
echo "top secret: quantum se bhi safe" > "$MOUNT/demo.txt"

echo
echo "=== 2. Vault ke andar se file padho (saaf text dikhna chahiye) ==="
cat "$MOUNT/demo.txt"

echo
echo "=== 3. Disk par stored file (size 28 bytes zyada hona chahiye) ==="
ls -l "$STORE/demo.txt.enc"

echo
echo "=== 4. Disk par file ka asli content (random bytes dikhne chahiye) ==="
xxd "$STORE/demo.txt.enc" | head -5

echo
echo "=== 5. Disk par 'top secret' kitni baar mila (0 aana chahiye) ==="
grep -c "top secret" "$STORE/demo.txt.enc"

echo
echo "=== 6. OpenSSL jaisa standard tool se kholne ki koshish (fail hona chahiye) ==="
if openssl enc -d -aes-256-gcm -in "$STORE/demo.txt.enc" -pass pass:guess 2>/dev/null | grep -q "top secret"; then
    echo "Khul gayi (ye nahi hona chahiye)"
else
    echo "Nahi khuli. Bina asli key ke file padhi nahi ja sakti."
fi