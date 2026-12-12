#!/usr/bin/env bash
# deploy.sh — push code/config from this Desktop copy to the server.
# Never touches server-side secrets (.env), datasets fetched server-side,
# or run/ outputs. Run from anywhere:
#   bash scripts/deploy.sh
set -uo pipefail
HOST="${ARCHRECON_HOST:-user@your-server.example.com}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

echo "[*] deploying code + config -> $HOST:~/archrecon"
scp -q -r common.py sources pipeline deepdive notify scripts config ai tests \
    README.md requirements.txt "$HOST:~/archrecon/"
if [ -d ai_hunting_pack/repos/SecretSieve/src ]; then
    ssh -o ConnectTimeout=20 "$HOST" 'mkdir -p ~/archrecon/ai_hunting_pack/repos/SecretSieve'
    scp -q -r ai_hunting_pack/repos/SecretSieve/src "$HOST:~/archrecon/ai_hunting_pack/repos/SecretSieve/"
fi
if [ -f accounts/keys.txt ] || [ -f accounts/keys_pool.txt ] || [ -f accounts/create_account.py ]; then
    ssh -o ConnectTimeout=20 "$HOST" 'mkdir -p ~/archrecon/accounts'
    [ -f accounts/keys.txt ] && scp -q accounts/keys.txt "$HOST:~/archrecon/accounts/keys.txt"
    [ -f accounts/keys_pool.txt ] && scp -q accounts/keys_pool.txt "$HOST:~/archrecon/accounts/keys_pool.txt"
    [ -f accounts/create_account.py ] && scp -q accounts/create_account.py "$HOST:~/archrecon/accounts/create_account.py"
fi
if [ -f bin/archhunter-runtime ]; then
    ssh -o ConnectTimeout=20 "$HOST" 'mkdir -p ~/archrecon/bin'
    scp -q bin/archhunter-runtime "$HOST:~/archrecon/bin/archhunter-runtime"
    ssh -o ConnectTimeout=20 "$HOST" 'chmod +x ~/archrecon/bin/archhunter-runtime'
fi
if [ -d ../ArchHunter/skills ]; then
    ssh -o ConnectTimeout=20 "$HOST" 'mkdir -p ~/archrecon/config/archhunter_skills'
    scp -q -r ../ArchHunter/skills/* "$HOST:~/archrecon/config/archhunter_skills/"
fi
ssh -o ConnectTimeout=20 "$HOST" 'chmod +x ~/archrecon/scripts/*.sh && echo "[+] deployed"'
