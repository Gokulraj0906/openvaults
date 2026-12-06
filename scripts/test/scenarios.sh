#!/usr/bin/env bash
# OpenVaults end-to-end scenario run. Real server: TLS 1.3, file storage, audit log.
set -u
export GOCACHE='G:\.openvault-build\gocache' GOTMPDIR='G:\.openvault-build\tmp' TMP='G:\.openvault-build\tmp' TEMP='G:\.openvault-build\tmp' CGO_ENABLED=0
REPO=/g/OPenVault
B="$REPO/bin/openvault.exe"
D=/g/.openvault-build/scn          # bash path
W='G:/.openvault-build/scn'        # windows path (for the server and SDKs)
H="python $(cd "$(dirname "$0")" && pwd)/probe.py"
R=$D/results.txt
PORT=18300
URL=https://localhost:$PORT
rm -rf $D; mkdir -p $D/home $D/tmp
: > $R
export USERPROFILE="$W/home" HOME="$D/home"     # never touch the real ~/.openvault-token
export OPENVAULT_ADDR=$URL OPENVAULT_CACERT="$W/tls/ca.crt"
unset OPENVAULT_TOKEN
export PYTHONIOENCODING=utf-8

P(){ echo "PASS|$1|$2|${3:-}" >> $R; echo "PASS $1 $2"; }
F(){ echo "FAIL|$1|$2|${3:-}" >> $R; echo "FAIL $1 $2 :: ${3:-}"; }
chk(){ local id=$1 desc=$2 cond=$3 ev=${4:-}; if eval "$cond"; then P "$id" "$desc" "$ev"; else F "$id" "$desc" "$ev"; fi; }
j(){ python -c "import sys,json;d=json.JSONDecoder().raw_decode(sys.stdin.read().lstrip())[0];print(eval(sys.argv[1]))" "$1"; }
st(){ $H "$@" --cacert "$W/tls/ca.crt" | head -1 | awk '{print $2}'; }   # status code only
ov(){ "$B" "$@"; }

SPID=""
start(){
  "$B" server -config "$W/${1:-cfg}.json" >> $D/server.log 2>&1 &
  SPID=$!
  for i in $(seq 1 40); do
    c=$($H GET $URL/v1/sys/health?ok=true --cacert "$W/tls/ca.crt" ${2:-} 2>/dev/null | head -1)
    [ "$c" = "STATUS 200" ] && return 0; sleep 0.25
  done; echo "server did not start"; tail -5 $D/server.log; return 1
}
stop(){ [ -n "$SPID" ] && taskkill //F //PID "$(cat /proc/$SPID/winpid 2>/dev/null)" >/dev/null 2>&1; wait $SPID 2>/dev/null; SPID=""; sleep 0.5; }
unseal3(){ for k in "$@"; do ov operator unseal "$k" >/dev/null; done; }

cfg(){ # name extra-json
cat > $D/$1.json <<EOF
{"listen_address":"127.0.0.1:$PORT",
 "tls":{"cert_file":"tls/server.crt","key_file":"tls/server.key"${3:-}},
 "storage":{"type":"file","path":"data/openvault.db"},
 "audit":{"file":"data/audit.log","checkpoint_every":20},
 "disable_mlock":true,"default_token_ttl":"1h"${2:-}}
EOF
}

echo "=== A. Build and automated tests"
cd $REPO
o=$(go vet ./... 2>&1); chk A1 "go vet clean on all packages" '[ -z "$o" ]' "$o"
o=$(gofmt -l . 2>&1); chk A2 "gofmt: no unformatted files" '[ -z "$o" ]' "$o"
o=$(go test -count=1 ./... 2>&1); chk A3 "go test ./... (crypto, storage, barrier, policy, API end-to-end)" '! echo "$o" | grep -q FAIL' "$(echo "$o" | grep -c '^ok') packages ok"
o=$(go test -count=1 -run Fuzz ./internal/vcrypto/ 2>&1); chk A4 "Shamir/AEAD fuzz seeds" '! echo "$o" | grep -q FAIL'
n=0; fails=""
for p in linux/amd64 linux/arm64 linux/arm linux/riscv64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64 openbsd/amd64 netbsd/amd64; do
  GOOS=${p%/*} GOARCH=${p#*/} go build -o /dev/null ./cmd/openvault 2>/dev/null && n=$((n+1)) || fails="$fails $p"
done
chk A5 "Cross-compile 12 OS/arch targets (static, CGO off)" '[ $n -eq 12 ]' "$n/12 built$fails"
cd $D

echo "=== B. Setup: TLS, config, init, unseal"
o=$(ov tls generate -dir "$W/tls" -hosts localhost,127.0.0.1 -client app1 2>&1)
chk B1 "tls generate: CA + server + client certs, no openssl" '[ -f tls/ca.crt ] && [ -f tls/server.key ] && [ -f tls/client.crt ]'
o=$(ov tls generate -dir "$W/tls" -hosts localhost 2>&1); chk B2 "tls generate refuses to overwrite without -force" 'echo "$o" | grep -q "already exists"'
cat > bad.json <<EOF
{"listen_address":"0.0.0.0:$PORT","tls_disable":false,"storage":{"type":"memory"},"audit":{"file":"a.log"}}
EOF
o=$(timeout 5 "$B" server -config "$W/bad.json" 2>&1); chk B3 "Server refuses to start with TLS on but no certificate" '[ -n "$o" ] && ! echo "$o" | grep -q "server started"' "$(echo "$o" | tail -1 | cut -c1-120)"
cat > bad2.json <<EOF
{"listen_address":"0.0.0.0:$PORT","storage":{"type":"memory"}}
EOF
o=$(timeout 5 "$B" server -config "$W/bad2.json" 2>&1); chk B4 "Server refuses to run without an audit sink" '! echo "$o" | grep -q "server started"' "$(echo "$o" | tail -1 | cut -c1-120)"
cfg cfg ',"rate_limit":{"per_second":1000,"burst":2000}'
start cfg
ov status >/dev/null 2>&1; e=$?; chk B5 "status exits 2 while uninitialised" '[ $e -eq 2 ]' "exit $e"
c=$(st GET $URL/v1/sys/health); chk B6 "health = 501 when not initialised" '[ "$c" = 501 ]' "$c"
INIT=$(ov operator init -shares 5 -threshold 3 -format json 2>&1)
ROOT=$(echo "$INIT" | j "d['root_token']"); K=($(echo "$INIT" | j "' '.join(d['keys_base64'])"))
chk B7 "operator init 5/3 returns 5 shares + root token" '[ ${#K[@]} -eq 5 ] && [[ $ROOT == ovs.* ]]'
o=$(ov operator init -format json 2>&1); chk B8 "second init is refused" 'echo "$o" | grep -qi "already"' "$(echo "$o"|head -1)"
c=$(st GET $URL/v1/sys/health); chk B9 "health = 503 while sealed" '[ "$c" = 503 ]' "$c"
c=$(st GET $URL/v1/kv/data/x --token $ROOT); chk B10 "API requests return 503 while sealed" '[ "$c" = 503 ]' "$c"
ov operator unseal "${K[0]}" >/dev/null; ov operator unseal "${K[1]}" >/dev/null
s=$(ov status -format json 2>/dev/null | j "d['progress']"); chk B11 "unseal progress 2/3 after two shares" '[ "$s" = 2 ]' "$s"
ov operator unseal -reset >/dev/null 2>&1; s=$(ov status -format json 2>/dev/null | j "d['progress']"); chk B12 "unseal -reset clears progress" '[ "$s" = 0 ]' "$s"
ov operator unseal "${K[0]}" >/dev/null; ov operator unseal "${K[1]}" >/dev/null
o=$(ov operator unseal "AAAA${K[2]:4}" 2>&1); s=$(ov status -format json 2>/dev/null | j "d['sealed']")
chk B13 "corrupted third share does not unseal" '[ "$s" = True ]' "$(echo "$o"|tail -1|cut -c1-100)"
unseal3 "${K[2]}" "${K[3]}" "${K[4]}"
ov status >/dev/null 2>&1; e=$?; chk B14 "3 valid shares unseal; status exits 0" '[ $e -eq 0 ]' "exit $e"
c=$(st GET $URL/v1/sys/health); chk B15 "health = 200 when unsealed" '[ "$c" = 200 ]'
export OPENVAULT_TOKEN=$ROOT

echo "=== C. Authentication and authorisation"
cat > app-read.json <<'EOF'
{"rules":[{"path":"kv/data/app/*","capabilities":["read"]},{"path":"kv/data/app/secret-admin","capabilities":["deny"]},{"path":"kv/metadata/app/*","capabilities":["list"]}]}
EOF
ov policy write app-read "$W/app-read.json" >/dev/null 2>&1; e=$?; chk C1 "policy write from file" '[ $e -eq 0 ]'
o=$(ov policy write broken - <<<'{"rules":[{"path":"x","capabilities":["reed"]}]}' 2>&1); chk C2 "invalid policy rejected with reason" 'echo "$o" | grep -q reed' "$(echo "$o"|head -1)"
ov kv put app/db user=u password=p1 >/dev/null; ov kv put app/secret-admin k=v >/dev/null; ov kv put other/x k=v >/dev/null
T1=$(ov token create -policy app-read -ttl 1h -field client_token 2>/dev/null)
c=$(st GET $URL/v1/kv/data/app/db --token $T1); chk C3 "policy allows read on kv/data/app/*" '[ "$c" = 200 ]' "$c"
c=$(st GET $URL/v1/kv/data/other/x --token $T1); chk C4 "default deny outside granted paths (403)" '[ "$c" = 403 ]' "$c"
c=$(st GET $URL/v1/kv/data/app/secret-admin --token $T1); chk C5 "explicit deny wins over a wildcard allow" '[ "$c" = 403 ]' "$c"
c=$(st PUT $URL/v1/kv/data/app/db --token $T1 --body '{"data":{"a":"b"}}'); chk C6 "read-only token cannot write (403)" '[ "$c" = 403 ]' "$c"
c=$(st GET $URL/v1/kv/data/app/db); chk C7 "no token -> 401/403" '[ "$c" = 401 ] || [ "$c" = 403 ]' "$c"
c=$(st GET $URL/v1/kv/data/app/db --token ovs.notarealtoken); chk C8 "bogus token -> 403" '[ "$c" = 403 ] || [ "$c" = 401 ]' "$c"
o=$(OPENVAULT_TOKEN=$T1 ov token capabilities kv/data/app/db kv/data/other/x -format json 2>&1)
chk C9 "token capabilities reports read vs deny" 'echo "$o" | grep -q read && echo "$o" | grep -q deny' "$(echo $o | tr -d '\n ' | cut -c1-120)"
T2=$(ov token create -policy app-read -num-uses 2 -field client_token 2>/dev/null)
a=$(st GET $URL/v1/kv/data/app/db --token $T2); b=$(st GET $URL/v1/kv/data/app/db --token $T2); c=$(st GET $URL/v1/kv/data/app/db --token $T2)
chk C10 "num_uses=2: third request refused" '[ "$a$b" = 200200 ] && [ "$c" != 200 ]' "$a,$b,$c"
T3=$(ov token create -policy app-read -ttl 2s -field client_token 2>/dev/null); sleep 3
c=$(st GET $URL/v1/kv/data/app/db --token $T3); chk C11 "TTL 2s token rejected after expiry" '[ "$c" = 403 ]' "$c"
cat > tokmaker.json <<'EOF'
{"rules":[{"path":"auth/token/create","capabilities":["update"]},{"path":"kv/data/app/*","capabilities":["read"]}]}
EOF
ov policy write token-maker "$W/tokmaker.json" >/dev/null
PARENT=$(ov token create -policy token-maker -field client_token 2>/dev/null)
CHILD=$(OPENVAULT_TOKEN=$PARENT ov token create -policy token-maker -field client_token 2>/dev/null)
o=$(OPENVAULT_TOKEN=$PARENT ov token create -policy root -field client_token 2>&1)
chk C12 "child cannot escalate to policies the parent lacks" '[[ $o != ovs.* ]]' "$(echo "$o"|head -1|cut -c1-100)"
ov token revoke "$PARENT" >/dev/null 2>&1
c=$(st GET $URL/v1/kv/data/app/db --token $CHILD); chk C13 "revoking a parent revokes its children" '[ "$c" = 403 ]' "$c"
T4J=$(ov token create -policy app-read -format json 2>/dev/null); T4=$(echo "$T4J"|j "d['client_token']"); ACC=$(echo "$T4J"|j "d['accessor']")
ov token revoke -accessor "$ACC" >/dev/null 2>&1; c=$(st GET $URL/v1/kv/data/app/db --token $T4)
chk C14 "revoke by accessor" '[ "$c" = 403 ]' "$c"
o=$(ov token lookup "$T1" -format json 2>/dev/null); chk C15 "token lookup never returns the secret" '! echo "$o" | grep -q "$T1" && echo "$o" | grep -q accessor'
ov approle write web -policy app-read -token-ttl 1h -secret-id-ttl 1h -secret-id-num-uses 1 >/dev/null 2>&1
RID=$(ov approle role-id web -format json | j "d['role_id']"); SID=$(ov approle secret-id web -format json | j "d['secret_id']")
o=$(ov login -method approle -role-id "$RID" -secret-id "$SID" 2>&1)
chk C16 "AppRole login works and saves the token" '[ -s home/.openvault-token ]' "$(echo "$o"|head -1|cut -c1-80)"
AT=$(cat home/.openvault-token); c=$(st GET $URL/v1/kv/data/app/db --token $AT); chk C17 "AppRole token gets the role's policy" '[ "$c" = 200 ]' "$c"
c=$(st POST $URL/v1/auth/approle/login --body "{\"role_id\":\"$RID\",\"secret_id\":\"$SID\"}"); chk C18 "single-use secret_id cannot be reused" '[ "$c" != 200 ]' "$c"
ov approle write locked -policy app-read -bound-cidr 10.0.0.0/8 >/dev/null 2>&1
RID2=$(ov approle role-id locked -format json | j "d['role_id']"); SID2=$(ov approle secret-id locked -format json | j "d['secret_id']")
c=$(st POST $URL/v1/auth/approle/login --body "{\"role_id\":\"$RID2\",\"secret_id\":\"$SID2\"}"); chk C19 "bound CIDR: login from 127.0.0.1 refused" '[ "$c" != 200 ]' "$c"
codes=""; for i in 1 2 3 4 5 6 7; do codes="$codes $(st POST $URL/v1/auth/approle/login --body "{\"role_id\":\"$RID\",\"secret_id\":\"wrong$i\"}")"; done
chk C20 "brute-force lockout: 429 after 5 failed logins" 'echo "$codes" | grep -q 429' "$codes"; $H POST $URL/v1/auth/approle/login --cacert "$W/tls/ca.crt" --body "{\"role_id\":\"$RID\",\"secret_id\":\"wrong9\"}" | head -2 >> $D/c20-detail.txt
o=$(OPENVAULT_TOKEN=$T1 ov token renew 2>&1); e=$?; chk C21 "token renew-self" '[ $e -eq 0 ]' "$(echo "$o"|head -1|cut -c1-80)"
rm -f home/.openvault-token

echo "=== D. KV secrets"
ov kv put svc/api key=abc url=https://x.test >/dev/null
v=$(ov kv get -field key svc/api 2>&1); chk D1 "put + get -field" '[ "$v" = abc ]' "$v"
ov kv put svc/api key=def url=https://x.test >/dev/null
v=$(ov kv get -version 1 -field key svc/api 2>&1); chk D2 "versions kept; read v1 after v2" '[ "$v" = abc ]' "$v"
o=$(ov kv put -cas 1 svc/api key=zzz 2>&1); e=$?; chk D3 "check-and-set: stale -cas 1 rejected" '[ $e -ne 0 ]' "$(echo "$o"|head -1|cut -c1-90)"
ov kv put -cas 2 svc/api key=ghi url=https://x.test >/dev/null 2>&1; chk D4 "check-and-set: correct -cas 2 accepted" '[ $? -eq 0 ]'
o=$(ov kv put -cas 0 svc/api a=b 2>&1); e=$?; chk D5 "-cas 0 refuses to overwrite an existing secret" '[ $e -ne 0 ]' "$(echo "$o"|head -1|cut -c1-90)"
ov kv patch svc/api extra=1 >/dev/null; o=$(ov kv get svc/api -format json | j "sorted(d['data'])")
chk D6 "patch merges fields" 'echo "$o" | grep -q extra && echo "$o" | grep -q url' "$o"
ov kv delete svc/api >/dev/null; c=$(st GET $URL/v1/kv/data/svc/api --token $ROOT); chk D7 "soft delete hides latest (404)" '[ "$c" = 404 ]' "$c"
ov kv undelete -versions 4 svc/api >/dev/null 2>&1; v=$(ov kv get -field extra svc/api 2>&1); chk D8 "undelete restores" '[ "$v" = 1 ]' "$v"
ov kv destroy -versions 1 svc/api >/dev/null 2>&1; o=$(ov kv get -version 1 svc/api 2>&1); chk D9 "destroy is permanent" '! echo "$o" | grep -q abc' "$(echo "$o"|head -1|cut -c1-80)"
ov kv put svc/nested/deep/one a=1 >/dev/null; o=$(ov kv list svc/ -format json 2>&1)
chk D10 "list shows folders and keys" 'echo "$o" | grep -q "nested/" && echo "$o" | grep -q api' "$(echo $o | tr -d ' \n')"
ov kv metadata put svc/api -max-versions 2 -custom owner=team-a >/dev/null 2>&1
for i in 1 2 3; do ov kv put svc/api key=k$i >/dev/null; done
o=$(ov kv metadata get svc/api -format json 2>&1); nv=$(echo "$o" | j "len(d['versions'])"); ow=$(echo "$o" | j "d['custom_metadata'].get('owner')")
chk D11 "max-versions prunes old versions; custom metadata stored" '[ "$nv" = 2 ] && [ "$ow" = team-a ]' "versions=$nv owner=$ow"
printf 'line1\nline2 "quoted" $dollar\n' > multi.txt
ov kv put svc/file cert=@"$W/multi.txt" >/dev/null; v=$(ov kv get -field cert svc/file)
chk D12 "value from @file (multi-line, quotes, \$) round-trips" '[ "$v" = "$(cat multi.txt)" ]'
echo -n "from-stdin" | ov kv put svc/stdin pw=- >/dev/null; v=$(ov kv get -field pw svc/stdin); chk D13 "value from stdin" '[ "$v" = from-stdin ]' "$v"
ov kv put "svc/ünïcode space" "naïve=日本語 ✓" >/dev/null 2>&1; v=$(ov kv get -field naïve "svc/ünïcode space" 2>&1)
chk D14 "unicode path and value" '[ "$v" = "日本語 ✓" ]' "$v"
c=$(st GET "$URL/v1/kv/data/svc/../../sys/policies" --token $ROOT); chk D15 "path traversal (..) rejected" '[ "$c" = 400 ] || [ "$c" = 404 ]' "$c"
ov kv put svc/exp db_url='postgres://u:p@h/db?x=1' api_key="it's" >/dev/null
o=$(ov kv export -as dotenv svc/exp); chk D16 "export dotenv" 'echo "$o" | grep -q "^DB_URL="' "$(echo "$o"|head -1)"
o=$(ov kv export -as powershell svc/exp); chk D17 "export PowerShell" 'echo "$o" | grep -q "\$env:DB_URL"'
o=$(ov kv export -as cmd svc/exp); chk D18 "export cmd.exe" 'echo "$o" | grep -qi "set \"\?DB_URL"' "$(echo "$o"|head -1)"
o=$(ov kv export -as env svc/exp); chk D19 "export POSIX env" 'echo "$o" | grep -q "export DB_URL="'
o=$(ov kv export -as json svc/exp); chk D20 "export json (env-style names)" 'echo "$o" | j "d[\"DB_URL\"]" | grep -q postgres'
python -c "print('{\"data\":{\"x\":\"'+'a'*2000000+'\"}}')" > big.json; c=$(curl -s --ssl-no-revoke -o /dev/null -w "%{http_code}" --cacert "$W/tls/ca.crt" -X PUT -H "Authorization: Bearer $ROOT" --data-binary @big.json $URL/v1/kv/data/big)
c2=$(st GET $URL/v1/kv/data/big --token $ROOT); chk D21 "request over 1 MiB rejected (413 or connection closed) and not stored" '{ [ "$c" = 413 ] || [ "$c" = 000 ]; } && [ "$c2" = 404 ]' "upload=$c stored=$c2"

echo "=== E. openvault run (any language, no SDK)"
ov kv put app/run db_url=postgres://x api_key=k1 >/dev/null; ov kv put shared/aws id=AK secret=SK >/dev/null
o=$(ov run -secret app/run -- sh -c 'echo "$DB_URL|$API_KEY"'); chk E1 "-secret injects fields as upper-case env vars" '[ "$o" = "postgres://x|k1" ]' "$o"
o=$(ov run -env MYDB=app/run#db_url -- sh -c 'echo "$MYDB"'); chk E2 "-env NAME=path#field" '[ "$o" = postgres://x ]' "$o"
o=$(ov run -secret shared/aws -prefix AWS_ -- sh -c 'echo "$AWS_ID $AWS_SECRET"'); chk E3 "-prefix" '[ "$o" = "AK SK" ]' "$o"
o=$(ov run -secret app/run -- sh -c 'echo "${OPENVAULT_TOKEN:-none}"'); chk E4 "child process never sees OPENVAULT_TOKEN" '[ "$o" = none ]' "$o"
ov run -secret app/run -- sh -c 'exit 7'; e=$?; chk E5 "child exit code propagates" '[ $e -eq 7 ]' "exit $e"
o=$(FOO=bar ov run -clean-env -secret app/run -- sh -c 'echo "${FOO:-unset}"' 2>&1); chk E6 "-clean-env drops the parent environment" '[ "$o" = unset ]' "$o"
o=$(ov run -secret app/run -- python -c "import os;print(os.environ['API_KEY'])"); chk E7 "works with Python" '[ "$o" = k1 ]'
o=$(ov run -secret app/run -- node -e "console.log(process.env.API_KEY)"); chk E8 "works with Node.js" '[ "$o" = k1 ]'
o=$(ov run -secret app/run -- cmd //c "echo %API_KEY%" 2>&1 | tr -d '\r'); chk E9 "works with cmd.exe" '[ "$o" = k1 ]' "$o"
o=$(ov run -secret does/not/exist -- sh -c 'echo ran' 2>&1); chk E10 "missing secret: child is not started" '! echo "$o" | grep -q ran' "$(echo "$o"|head -1|cut -c1-80)"

echo "=== F. Transit (encryption as a service)"
ov transit create orders >/dev/null
CT=$(ov transit encrypt -context order-42 orders "4111 1111 1111 1111" -format json | j "d['ciphertext']")
v=$(ov transit decrypt -context order-42 orders "$CT" 2>&1); chk F1 "encrypt/decrypt with context" '[ "$v" = "4111 1111 1111 1111" ]' "$v"
o=$(ov transit decrypt -context order-43 orders "$CT" 2>&1); chk F2 "wrong context fails authentication" '[ "$o" != "4111 1111 1111 1111" ]' "$(echo "$o"|head -1|cut -c1-90)"
TAM=$(python -c "import sys;c=sys.argv[1];p=c.rfind(':')+1;import base64;b=bytearray(base64.b64decode(c[p:]));b[-1]^=1;print(c[:p]+base64.b64encode(bytes(b)).decode())" "$CT")
o=$(ov transit decrypt -context order-42 orders "$TAM" 2>&1); chk F3 "tampered ciphertext rejected" '[ "$o" != "4111 1111 1111 1111" ]'
ov transit rotate orders >/dev/null; v=$(ov transit decrypt -context order-42 orders "$CT"); chk F4 "after rotate, v1 ciphertext still decrypts" '[ "$v" = "4111 1111 1111 1111" ]'
CT2=$(ov transit rewrap -context order-42 orders "$CT" -format json | j "d['ciphertext']"); chk F5 "rewrap upgrades ov:v1 -> ov:v2" '[[ $CT2 == ov:v2:* ]]' "${CT2:0:8}"
ov transit config orders -min-decryption-version 2 >/dev/null; o=$(ov transit decrypt -context order-42 orders "$CT" 2>&1)
chk F6 "min-decryption-version retires v1" '[ "$o" != "4111 1111 1111 1111" ]' "$(echo "$o"|head -1|cut -c1-80)"
for b in 128 256 512; do n=$(ov transit datakey -bits $b orders -format json | j "len(__import__('base64').b64decode(d['plaintext']))*8"); [ "$n" = $b ] || bits_bad="$bits_bad $b"; done
chk F7 "datakey 128/256/512 bits" '[ -z "${bits_bad:-}" ]'
o=$(ov transit datakey -wrapped-only orders -format json); chk F8 "datakey -wrapped-only omits plaintext" '! echo "$o" | grep -q plaintext'
HM=$(ov transit hmac orders "msg" -format json | j "d['hmac']"); o=$(ov transit verify -hmac orders "$HM" "msg" -format json | j "d['valid']"); o2=$(ov transit verify -hmac orders "$HM" "msg2" -format json | j "d['valid']")
chk F9 "HMAC + verify (and mismatch detected)" '[ "$o$o2" = TrueFalse ]' "$o/$o2"
for t in ed25519 ecdsa-p256 ml-dsa-65 hybrid-ed25519-ml-dsa-65; do
  ov transit create -type $t sig-$t >/dev/null
  S=$(ov transit sign sig-$t "release-1.0" -format json | j "d['signature']")
  a=$(ov transit verify sig-$t "$S" "release-1.0" -format json | j "d['valid']"); b=$(ov transit verify sig-$t "$S" "release-1.1" -format json | j "d['valid']")
  chk F10-$t "sign/verify $t (tamper detected)" '[ "$a$b" = TrueFalse ]' "$a/$b"
done
o=$(ov transit encrypt sig-ed25519 hi 2>&1); e=$?; chk F11 "signing key refuses to encrypt" '[ $e -ne 0 ] && ! echo "$o" | grep -q ov:v' "$(echo "$o"|head -1|cut -c1-80)"
o=$(ov api POST transit/encrypt/orders '{"batch_input":[{"plaintext":"YQ=="},{"plaintext":"Yg=="},{"plaintext":"Yw=="}]}' -format json 2>&1)
chk F12 "batch encrypt (3 items in one call)" '[ "$(echo "$o" | j "len(d[\"batch_results\"])")" = 3 ]'
head -c 300000 /dev/urandom > bin.dat; CTB=$(ov transit encrypt orders @"$W/bin.dat" -format json | j "d['ciphertext']")
echo "{\"ciphertext\":\"$CTB\"}" > dec.json; ov api POST transit/decrypt/orders @"$W/dec.json" -format json | j "d['plaintext']" | python -c "import sys,base64;open('bin.out','wb').write(base64.b64decode(sys.stdin.read()))"
chk F13 "300 KB binary file round-trips" 'cmp -s bin.dat bin.out'
o=$(ov transit delete orders 2>&1); e=$?; chk F14 "key deletion blocked unless deletion_allowed" '[ $e -ne 0 ]' "$(echo "$o"|head -1|cut -c1-80)"
ov transit create tmpk >/dev/null; ov transit config tmpk -deletion-allowed true >/dev/null; ov transit delete tmpk >/dev/null 2>&1; e=$?; chk F15 "key deletion after opt-in" '[ $e -eq 0 ]'

echo "=== G. Operator: rotation, restart, backup/restore, rekey, generate-root, seal"
ov operator rotate kek >/dev/null 2>&1; a=$?; ov operator rotate namespace kv >/dev/null 2>&1; b=$?
kv=$(ov operator key-status -format json | j "d['kek_version'],d['namespace_versions']['kv']")
v=$(ov kv get -field user app/db); chk G1 "rotate KEK + kv namespace key; data still readable" '[ $a$b = 00 ] && [ "$v" = u ]' "versions $kv"
stop; start cfg
s=$(ov status -format json 2>/dev/null | j "d['sealed']"); chk G2 "after restart the vault is sealed" '[ "$s" = True ]'
unseal3 "${K[0]}" "${K[2]}" "${K[4]}"
v=$(ov kv get -field user app/db 2>&1); chk G3 "data persisted across restart (file storage)" '[ "$v" = u ]' "$v"
c=$(st GET $URL/v1/kv/data/app/db --token $T1); chk G4 "tokens persist across restart" '[ "$c" = 200 ]' "$c"
ov operator backup "$W/snap.db" >/dev/null 2>&1; chk G5 "online backup snapshot" '[ -s snap.db ]' "$(wc -c < snap.db 2>/dev/null) bytes"
o=$(strings snap.db 2>/dev/null | grep -c "postgres://x"); chk G6 "snapshot contains no plaintext secrets" '[ "$o" = 0 ]' "$o matches"
ov kv put after/backup x=1 >/dev/null
stop; cp data/openvault.db data/openvault.db.pre-restore; cp snap.db data/openvault.db; start cfg; unseal3 "${K[0]}" "${K[1]}" "${K[2]}"
a=$(ov kv get -field user app/db 2>&1); c=$(st GET $URL/v1/kv/data/after/backup --token $ROOT)
chk G7 "restore from snapshot: old data back, later writes gone" '[ "$a" = u ] && [ "$c" = 404 ]' "app/db=$a after/backup=$c"
stop; "$B" server -config "$W/cfg.json" >> $D/server.log 2>&1 & SPID=$!; sleep 1.5; taskkill //F //PID "$(cat /proc/$SPID/winpid)" >/dev/null 2>&1; wait $SPID 2>/dev/null; SPID=""
start cfg; unseal3 "${K[0]}" "${K[1]}" "${K[2]}"; v=$(ov kv get -field user app/db 2>&1)
chk G8 "hard kill (crash) then restart: no corruption" '[ "$v" = u ]' "$v"
RK=$(ov operator rekey -init -shares 3 -threshold 2 -format json); NON=$(echo "$RK" | j "d['nonce']")
ov operator rekey -nonce "$NON" "${K[0]}" >/dev/null; ov operator rekey -nonce "$NON" "${K[1]}" >/dev/null
RO=$(ov operator rekey -nonce "$NON" "${K[2]}" -format json); NK=($(echo "$RO" | j "' '.join(d.get('keys_base64',[]))"))
chk G9 "rekey 5/3 -> 3/2 with quorum" '[ ${#NK[@]} -eq 3 ]' "${#NK[@]} new shares"
stop; start cfg
o=$(ov operator unseal "${K[0]}" 2>&1; ov operator unseal "${K[1]}" 2>&1; ov operator unseal "${K[2]}" 2>&1); s=$(ov status -format json | j "d['sealed']")
chk G10 "old shares no longer unseal" '[ "$s" = True ]'
ov operator unseal -reset >/dev/null 2>&1; unseal3 "${NK[0]}" "${NK[2]}"; s=$(ov status -format json | j "d['sealed']")
chk G11 "2 of the new shares unseal" '[ "$s" = False ]'
G=$(ov operator generate-root "${NK[1]}" -format json); GN=$(echo "$G" | j "d.get('nonce','')")
G2=$(ov operator generate-root -nonce "$GN" "${NK[2]}" -format json); NR=$(echo "$G2" | j "d.get('root_token','')")
c=$(st GET $URL/v1/sys/policies --token "$NR"); chk G12 "generate-root with quorum mints a working root token" '[[ $NR == ovs.* ]] && [ "$c" = 200 ]' "$c"
ov token revoke "$NR" >/dev/null 2>&1; c=$(st GET $URL/v1/sys/policies --token "$NR"); chk G13 "emergency root token can be revoked" '[ "$c" = 403 ]' "$c"
o=$(OPENVAULT_TOKEN=$T1 ov operator seal 2>&1); s=$(ov status -format json | j "d['sealed']"); chk G14 "non-sudo token cannot seal" '[ "$s" = False ]'
ov operator seal >/dev/null 2>&1; s=$(ov status -format json | j "d['sealed']"); c=$(st GET $URL/v1/kv/data/app/db --token $ROOT)
chk G15 "operator seal: immediate 503 for everyone" '[ "$s" = True ] && [ "$c" = 503 ]' "$c"
unseal3 "${NK[0]}" "${NK[1]}"

echo "=== H. Audit log"
o=$(ov audit verify -fetch-key "$W/data/audit.log" 2>&1); e=$?; chk H1 "audit verify: chain + signed checkpoints OK" '[ $e -eq 0 ]' "$(echo "$o" | tr '\n' ' ' | cut -c1-140)"
n=$(grep -c "postgres://x\|p1\b\|4111 1111" data/audit.log); chk H2 "audit log holds no plaintext secrets or tokens" '[ "$n" = 0 ] && ! grep -q "$ROOT" data/audit.log' "$n hits"
grep -q '"path":"kv/data/app/db"' data/audit.log; chk H3 "audit records request paths" '[ $? -eq 0 ]'
cp data/audit.log tam.log; python - "$W/tam.log" <<'PY'
import sys; p=sys.argv[1]; L=open(p,encoding='utf-8').read().split('\n'); i=len(L)//2; L[i]=L[i].replace('"GET"','"PUT"',1) if '"GET"' in L[i] else L[i].replace('kv','kx',1); open(p,'w',encoding='utf-8',newline='\n').write('\n'.join(L))
PY
o=$(ov audit verify -fetch-key "$W/tam.log" 2>&1); e=$?; chk H4 "edited entry detected" '[ $e -ne 0 ]' "$(echo "$o"|tail -1|cut -c1-100)"
cp data/audit.log del.log; python - "$W/del.log" <<'PY'
import sys; p=sys.argv[1]; L=open(p,encoding='utf-8').read().split('\n'); del L[len(L)//3]; open(p,'w',encoding='utf-8',newline='\n').write('\n'.join(L))
PY
o=$(ov audit verify -fetch-key "$W/del.log" 2>&1); e=$?; chk H5 "deleted entry detected" '[ $e -ne 0 ]' "$(echo "$o"|tail -1|cut -c1-100)"

echo "=== I. Transport and HTTP hardening"
o=$($H GET $URL/v1/sys/health --cacert "$W/tls/ca.crt" --tls12 | head -2 | tr '\n' ' '); chk I1 "TLS 1.2 clients refused (TLS 1.3 only)" 'echo "$o" | grep -q ERR' "$(echo $o|cut -c1-100)"
o=$($H GET $URL/v1/sys/health 2>&1 | head -2 | tr '\n' ' '); chk I2 "untrusted certificate fails without the CA" 'echo "$o" | grep -q ERR'
o=$($H GET $URL/ui/ --cacert "$W/tls/ca.crt" --hdr); chk I3 "UI served with a strict CSP" 'echo "$o" | grep -qi "content-security-policy: default-src .self."'
o=$($H GET $URL/ --cacert "$W/tls/ca.crt"); chk I4 "/ redirects to the UI" 'echo "$o" | grep -q OpenVaults'
for f in logo-light.png favicon.png app.js app.css; do c=$(st GET $URL/ui/$f); [ "$c" = 200 ] || uibad="$uibad $f"; done
chk I5 "UI assets (logo, favicon, js, css) load" '[ -z "${uibad:-}" ]' "${uibad:-}"
c=$(st GET $URL/v1/sys/metrics); c2=$(st GET $URL/v1/sys/metrics --token $ROOT); o=$($H GET $URL/v1/sys/metrics --token $ROOT --cacert "$W/tls/ca.crt" | grep -c '^openvault_')
chk I6 "metrics need a token; Prometheus format" '[ "$c" != 200 ] && [ "$c2" = 200 ] && [ "$o" -gt 0 ]' "anon=$c auth=$c2 series=$o"
o=$($H GET $URL/v1/sys/health --cacert "$W/tls/ca.crt" --hdr); chk I7 "every response has an X-Request-Id / request_id" 'echo "$o" | grep -q request_id'
o=$($H GET $URL/v1/kv/data/app/db --token $ROOT --cacert "$W/tls/ca.crt" --hdr); chk I8 "secret responses are Cache-Control: no-store" 'echo "$o" | grep -qi "cache-control: no-store"' "$(echo "$o" | grep -i cache-control)"
stop
cfg mtls '' ',"client_ca_file":"tls/ca.crt","require_client_cert":true'
cfg rl ',"rate_limit":{"per_second":2,"burst":5}'
start mtls "--cert $W/tls/client.crt --key $W/tls/client.key"
o=$($H GET $URL/v1/sys/health --cacert "$W/tls/ca.crt" | head -1); chk I9 "mTLS: client without certificate refused" '[ "$o" = "STATUS ERR" ]' "$o"
o=$($H GET $URL/v1/sys/seal-status --cacert "$W/tls/ca.crt" --cert "$W/tls/client.crt" --key "$W/tls/client.key" | head -1); chk I10 "mTLS: client with certificate accepted" '[ "$o" = "STATUS 200" ]' "$o"
o=$(ov status -client-cert "$W/tls/client.crt" -client-key "$W/tls/client.key" -format json 2>&1 | j "d['sealed']"); chk I11 "CLI works over mTLS" '[ "$o" = True ]' "$o"
stop; start rl
codes=$(python - "https://127.0.0.1:$PORT" "$W/tls/ca.crt" <<'PY'
import sys,ssl,urllib.request,urllib.error
ctx=ssl.create_default_context(cafile=sys.argv[2]); out=[]
for i in range(15):
    try: out.append(str(urllib.request.urlopen(sys.argv[1]+"/v1/sys/seal-status",context=ctx).status))
    except urllib.error.HTTPError as e: out.append(str(e.code))
print(" ".join(out))
PY
)
chk I12 "per-IP rate limit returns 429" 'echo "$codes" | grep -q 429' "$codes"
stop; start cfg; unseal3 "${NK[0]}" "${NK[1]}"

echo "=== J. SDKs and raw HTTP"
cd $REPO/sdk/python
o=$(OPENVAULT_TOKEN=$ROOT python - "$W" <<'PY' 2>&1
import sys, openvault
W=sys.argv[1]
c=openvault.Client.from_env(cache_ttl=60)
c.kv_put("sdk/py",{"lang":"python","n":1}); assert c.kv_get("sdk/py")["lang"]=="python"
ct=c.encrypt("sig-ed25519x" if False else "orders2", "x", context="c") if False else None
c.request("POST","transit/keys/pyk",{"type":"aes256-gcm"})
ct=c.encrypt("pyk","hello",context="ctx"); assert c.decrypt("pyk",ct,context="ctx")==b"hello"
try:
    c.kv_get("sdk/missing"); print("no-error")
except openvault.NotFound: pass
bad=openvault.Client(address=c.address, token="ovs.bad", ca_cert=W+"/tls/ca.crt")
try: bad.kv_get("sdk/py"); print("no-error")
except openvault.PermissionDenied: pass
print("PYOK")
PY
); chk J1 "Python SDK over TLS: kv, transit, typed errors" 'echo "$o" | grep -q PYOK' "$(echo "$o"|tail -1|cut -c1-120)"
cd $REPO/sdk/node
o=$(OPENVAULT_TOKEN=$ROOT node -e '
const {Client,OpenVaultError}=require("./index.js");
(async()=>{const c=Client.fromEnv();
await c.kvPut("sdk/node",{lang:"node"}); if((await c.kvGet("sdk/node")).lang!=="node") throw 1;
await c.createKey("nodek"); const ct=await c.encrypt("nodek","hey","ctx"); if((await c.decrypt("nodek",ct,"ctx")).toString()!=="hey") throw 2;
const s=await c.request("GET","sys/seal-status"); try{await c.kvGet("sdk/nope")}catch(e){if(!(e instanceof OpenVaultError&&e.notFound)) throw 3}
console.log("NODEOK")})().catch(e=>{console.error("ERR",e&&e.message,e&&e.cause);process.exit(1)})' 2>&1); echo "$o" > $D/node-detail.txt
chk J2 "Node SDK over TLS with OPENVAULT_CACERT only (no extra packages)" 'echo "$o" | grep -q NODEOK' "$(echo "$o"|tail -1|cut -c1-120)"
mkdir -p $D/gosdk; cat > $D/gosdk/main.go <<'EOF'
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/gokulraj0906/openvaults/pkg/client"
)

func main() {
	c, err := client.FromEnv()
	if err != nil { fmt.Println("ERR", err); os.Exit(1) }
	ctx := context.Background()
	if _, err := c.KVPut(ctx, "sdk/go", map[string]any{"lang": "go"}, -1); err != nil { fmt.Println("ERR", err); os.Exit(1) }
	m, err := c.KVGet(ctx, "sdk/go")
	if err != nil || m["lang"] != "go" { fmt.Println("ERR", err); os.Exit(1) }
	ct, err := c.Encrypt(ctx, "pyk", []byte("go!"), nil)
	if err != nil { fmt.Println("ERR", err); os.Exit(1) }
	pt, err := c.Decrypt(ctx, "pyk", ct, nil)
	if err != nil || string(pt) != "go!" { fmt.Println("ERR", err); os.Exit(1) }
	_, err = c.KVGet(ctx, "sdk/none")
	if !client.IsNotFound(err) { fmt.Println("ERR not-found", err); os.Exit(1) }
	fmt.Println("GOOK")
}
EOF
cp $D/gosdk/main.go $REPO/cmd/zz_sdkcheck_main.go.tmp 2>/dev/null; rm -f $REPO/cmd/zz_sdkcheck_main.go.tmp
mkdir -p $REPO/internal/zzsdkcheck && sed 's/^package main/package main/' $D/gosdk/main.go > $REPO/internal/zzsdkcheck/main.go
o=$(cd $REPO && OPENVAULT_TOKEN=$ROOT go run ./internal/zzsdkcheck 2>&1); rm -rf $REPO/internal/zzsdkcheck
chk J3 "Go SDK over TLS: kv, transit, IsNotFound" 'echo "$o" | grep -q GOOK' "$(echo "$o"|tail -1|cut -c1-120)"
o=$(curl -s --ssl-no-revoke --cacert "$W/tls/ca.crt" -H "Authorization: Bearer $ROOT" $URL/v1/kv/data/sdk/py 2>&1); chk J4 "plain curl works (any language with HTTP)" 'echo "$o" | grep -q python' "$(echo "$o"|cut -c1-80)"
o=$(curl -s --ssl-no-revoke --cacert "$W/tls/ca.crt" -H "X-OpenVault-Token: $ROOT" $URL/v1/kv/data/sdk/py 2>&1); chk J5 "X-OpenVault-Token header alternative" 'echo "$o" | grep -q python'
cd $D

echo "=== K. Platform / CLI usability"
o=$(ov service install -config "$W/nope.json" 2>&1); chk K1 "Windows service install validates config first" 'echo "$o" | grep -qi "config"' "$(echo "$o"|head -1|cut -c1-100)"
o=$(ov version); chk K2 "version command" 'echo "$o" | grep -q openvault'
ov kv get -h >/dev/null 2>&1; e=$?; chk K3 "'-h' help exits 0 (no error)" '[ $e -eq 0 ]' "exit $e"
o=$(ov nosuchcmd 2>&1); chk K4 "unknown command gives a helpful error" 'echo "$o" | grep -q "openvault help"'
o=$(OPENVAULT_ADDR=https://localhost:1 ov status 2>&1); e=$?; chk K5 "unreachable server: status exits 1 with a clear error" '[ $e -eq 1 ]' "$(echo "$o"|head -1|cut -c1-100)"
o=$(ov kv get -format json app/db | j "d['data']['user']"); chk K6 "-format json output for scripting" '[ "$o" = u ]'

stop
echo; echo "SUMMARY: $(grep -c '^PASS' $R) passed, $(grep -c '^FAIL' $R) failed"
