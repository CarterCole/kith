#!/usr/bin/env bash
# Exercises every CLI flow against a local hub. Usage: scripts/cli-flows.sh
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q -p kith-cli
K="$PWD/target/debug/kith"
D="$PWD/.kith-demo/cli"
PORT=${PORT:-7788}
export KITH_HUB=http://localhost:$PORT
rm -rf "$D" && mkdir -p "$D"
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
# On macOS, keys go to the login keychain (and this device's key into the Secure
# Enclave); each run makes new identities, so drop their keychain items at the end.
cleanup() { kill "${HUB:-}" "${WFS:-}" 2>/dev/null || true; for h in ada bob phone carol server swarm acme; do $K --home "$D/$h" keys forget --yes 2>/dev/null || true; done; }
trap cleanup EXIT

step "create identities (Ada uses an Ethereum wallet as a recovery signer; Bob keeps his keys in a file for now)"
$K --home "$D/ada" init --wallet > "$D/ada.did"
$K --home "$D/bob" init --keystore file > "$D/bob.did" 2>/dev/null
$K --home "$D/ada" keys list | python3 -c 'import sys,json;print("ada keys:", ", ".join(k["role"]+"="+k["where"] for k in json.load(sys.stdin)["keys"]))'
sed -e "s|__ADA__|$(cat "$D/ada.did")|g" -e "s|__BOB__|$(cat "$D/bob.did")|g" examples/policy/bundle.template.json > "$D/bundle.json"

$K hub serve --addr 127.0.0.1:$PORT --data "$D/hub" --bundle "$D/bundle.json" --contact-outbox "$D/outbox.jsonl" > "$D/hub.log" 2>&1 &
HUB=$!
for _ in $(seq 50); do curl -sf "$KITH_HUB/.well-known/jwks.json" >/dev/null && break; sleep 0.1; done
$K --home "$D/ada" publish && $K --home "$D/bob" publish

step "session-chain login with this device's key alone (AAL1: billing-reader, not billing-admin)"
$K --home "$D/ada" login --aud api://invoices

step "TOTP: enroll, confirm, step up to AAL2 (dynamic role billing-admin appears)"
SECRET=$($K --home "$D/ada" totp enroll | python3 -c "import sys,json;print(json.load(sys.stdin)['secret'])")
$K --home "$D/ada" totp confirm "$($K totp code "$SECRET")" >/dev/null
echo "waiting for the next TOTP window…"; sleep $((31 - $(date +%s) % 30))
$K --home "$D/ada" login --aud api://invoices --totp "$($K totp code "$SECRET")"

if [[ "$(uname)" == Darwin ]]; then
  step "keychain: move Bob's keys out of identity.json into the login keychain, then keep using them"
  test "$(grep -c '"secret"' "$D/bob/identity.json")" -gt 0
  $K --home "$D/bob" keys migrate
  if grep -q '"secret"' "$D/bob/identity.json"; then echo "FAIL: secrets left in identity.json"; exit 1; fi
  $K --home "$D/bob" keys list | python3 -c "import sys,json;ks=json.load(sys.stdin)['keys'];assert all(k['where']=='keychain' for k in ks),ks;print('bob keys in keychain:', len(ks))"
fi

step "challenge login (SIWE-style) signed by a device key"
$K --home "$D/bob" login --method challenge --aud api://invoices

step "a session key signs a message, and a token bound to that key goes with it (spec §3.5, §3.6)"
printf 'reboot pi-7' | $K --home "$D/ada" sign --session --context zeroflip/msg > "$D/signed.json"
$K --home "$D/ada" token zeroflip --bound > "$D/bound.jwt"
# check_pair <signature json> <token file> <context> <payload>: the token names the key that
# signed (cnf.jkt = RFC 7638 thumbprint of its JWK), and the signature covers kith-sign/v1,
# the context and the payload, and nothing in another context.
check_pair() { node -e '
const fs = require("fs"), c = require("crypto"), [sf, tf, ctx, payload] = process.argv.slice(1);
const s = JSON.parse(fs.readFileSync(sf));
const t = JSON.parse(Buffer.from(fs.readFileSync(tf, "utf8").trim().split(".")[1], "base64url"));
const jkt = c.createHash("sha256").update(JSON.stringify({crv: "Ed25519", kty: "OKP", x: s.x})).digest("base64url");
if (t.cnf?.jkt !== jkt || s.jkt !== jkt) throw new Error("token not bound to the signing key: " + JSON.stringify(t.cnf));
const key = c.createPublicKey({key: {kty: "OKP", crv: "Ed25519", x: s.x}, format: "jwk"});
const sig = Buffer.from(s.sig, "base64url");
if (!c.verify(null, Buffer.from(`kith-sign/v1\n${ctx}\n${payload}`), key, sig)) throw new Error("bad signature");
if (c.verify(null, Buffer.from(`kith-sign/v1\n${ctx}x\n${payload}`), key, sig)) throw new Error("context not bound");
console.log("aud", t.aud, (t.inst ? "instance " + t.inst + " " : "") + "bound to", jkt, "and the signature verifies (good)");
' "$@"; }
check_pair "$D/signed.json" "$D/bound.jwt" zeroflip/msg 'reboot pi-7'
test "$($K --home "$D/ada" token zeroflip --bound)" = "$(cat "$D/bound.jwt")" && echo "the bound token is cached (good)"
printf 'x' | $K --home "$D/ada" sign --context zeroflip/msg | python3 -c "import sys,json;s=json.load(sys.stdin);assert s['key'].startswith('did:key:') and 'x' not in s,s;print('a device key signs too, without --session (good)')"
if printf 'x' | $K --home "$D/ada" sign --session --context $'a\nb' 2>/dev/null; then echo "FAIL: a context with a newline was signed"; exit 1; fi
echo "a context with a newline is refused (good)"

step "bundle file: check it, and a broken copy leaves the last good one in force"
$K bundle check "$D/bundle.json"
cp "$D/bundle.json" "$D/bundle.good.json"
echo '{"version": 1, "roles": {' > "$D/bundle.json"
if $K bundle check "$D/bundle.json" 2>/dev/null; then echo "FAIL: a broken bundle passed the check"; exit 1; fi
out=$($K --home "$D/ada" login --aud api://invoices 2>&1)
grep -q '"billing-reader"' <<<"$out" || { echo "FAIL: the hub dropped the last good bundle: $out"; exit 1; }
echo "still billing-reader with a broken file on disk (good)"
mv "$D/bundle.good.json" "$D/bundle.json"

step "enroll a passkey device and use it on another machine"
$K --home "$D/ada" device add --name phone --kind passkey --out "$D/phone.json"
$K --home "$D/phone" device import "$D/phone.json"
$K --home "$D/phone" login --aud api://invoices
$K --home "$D/phone" login --method challenge --aud api://invoices

step "private alias: commit, prove to one audience, verify"
$K --home "$D/ada" alias new gaming
$K --home "$D/ada" alias prove gaming --aud https://shop.example > "$D/proof.json"
$K --home "$D/bob" alias verify "$D/proof.json" --aud https://shop.example
if $K --home "$D/bob" alias verify "$D/proof.json" --aud https://other.example 2>/dev/null; then echo "FAIL: proof accepted for wrong audience"; exit 1; fi
echo "rejected for the wrong audience (good)"

WF=$((PORT+1))
step "public alias: a host serves Ada's WebFinger back-link; it resolves only once her KEL links it; Bob names her"
mkdir -p "$D/wf/.well-known"
# The host names both Ada and Bob; only a root whose KEL links the alias back counts.
printf '{"links":[{"rel":"urn:kith:root","href":"%s"},{"rel":"urn:kith:root","href":"%s"}]}' "$(cat "$D/ada.did")" "$(cat "$D/bob.did")" > "$D/wf/.well-known/webfinger"
(cd "$D/wf" && exec python3 -m http.server "$WF") > "$D/wf.log" 2>&1 &
WFS=$!
for _ in $(seq 50); do curl -sf "http://localhost:$WF/.well-known/webfinger" >/dev/null && break; sleep 0.1; done
if $K --home "$D/bob" resolve "mailto:ada@localhost:$WF" 2>/dev/null; then echo "FAIL: resolved before Ada linked the alias"; exit 1; fi
echo "a back-link alone does not resolve (good)"
$K --home "$D/ada" alias link "mailto:ada@localhost:$WF"
$K --home "$D/bob" resolve "mailto:ada@localhost:$WF" | python3 -c "import sys,json;r=json.load(sys.stdin);assert r['did']==open('$D/ada.did').read().strip(),r;print('resolved via',r['via'])"
$K --home "$D/bob" name add ada "mailto:ada@localhost:$WF" >/dev/null
$K --home "$D/ada" name add bob "$(cat "$D/bob.did")" >/dev/null
$K --home "$D/bob" name list | python3 -c "import sys,json;ns=json.load(sys.stdin);assert [n['name'] for n in ns]==['ada'],ns;print('bob knows:',', '.join(n['name']+' via '+n.get('via','a pinned DID') for n in ns))"
if $K --home "$D/bob" name add ada "$(cat "$D/bob.did")" 2>/dev/null; then echo "FAIL: a name moved without --replace"; exit 1; fi
echo "a name does not move silently (good)"

step "collisions: two roots linking one alias is ambiguous, a pinned name is checked, a private label cannot repeat"
$K --home "$D/ada" alias link "mailto:team@localhost:$WF"
$K --home "$D/bob" alias link "mailto:team@localhost:$WF"
if OUT=$($K --home "$D/bob" resolve "mailto:team@localhost:$WF" 2>&1); then echo "FAIL: an alias two roots link resolved to one"; exit 1; fi
echo "$OUT" | grep -q "ambiguous" && echo "$OUT" | grep -q "$(cat "$D/ada.did")" && echo "$OUT" | grep -q "$(cat "$D/bob.did")" || { echo "FAIL: ambiguity error does not name both roots: $OUT"; exit 1; }
echo "ambiguous, and both roots are named (good)"
$K --home "$D/bob" resolve "mailto:ada@localhost:$WF" >/dev/null   # the host names Bob too, but his KEL does not link ada@
echo "a root the host names but whose KEL does not link back is ignored (good)"
$K --home "$D/bob" name check | python3 -c "import sys,json;r=json.load(sys.stdin);assert [x['status'] for x in r]==['ok'],r;print('name check:', r[0]['name'], r[0]['status'])"
$K --home "$D/ada" name check | python3 -c "import sys,json;r=json.load(sys.stdin);assert [x['status'] for x in r]==['pinned'],r;print('name check:', r[0]['name'], r[0]['status'])"
# Bob links ada@ too, and the host stops naming Ada: the alias now resolves to Bob.
$K --home "$D/bob" alias link "mailto:ada@localhost:$WF"
printf '{"links":[{"rel":"urn:kith:root","href":"%s"}]}' "$(cat "$D/bob.did")" > "$D/wf/.well-known/webfinger"
if CHK=$($K --home "$D/bob" name check 2>/dev/null); then echo "FAIL: a moved name passed the check"; exit 1; fi
echo "$CHK" | python3 -c "import sys,json;r=json.load(sys.stdin);assert r[0]['status']=='moved' and r[0]['now']==open('$D/bob.did').read().strip(),r;print('name check:', r[0]['name'], r[0]['status'])"
$K --home "$D/bob" name list | python3 -c "import sys,json;n=json.load(sys.stdin)[0];assert n['did']==open('$D/ada.did').read().strip(),n;print('the name still points at Ada (good)')"
# The host drops its back-link altogether.
printf '{"links":[]}' > "$D/wf/.well-known/webfinger"
if CHK=$($K --home "$D/bob" name check 2>/dev/null); then echo "FAIL: an unresolvable name passed the check"; exit 1; fi
echo "$CHK" | python3 -c "import sys,json;r=json.load(sys.stdin);assert r[0]['status']=='unresolved',r;print('name check:', r[0]['name'], r[0]['status'])"
SEQ=$($K --home "$D/ada" status | python3 -c "import sys,json;print(json.load(sys.stdin)['seq'])")
if $K --home "$D/ada" alias new gaming 2>/dev/null; then echo "FAIL: a second private alias took the label gaming"; exit 1; fi
test "$($K --home "$D/ada" status | python3 -c "import sys,json;print(json.load(sys.stdin)['seq'])")" = "$SEQ" || { echo "FAIL: the refused alias still committed to the KEL"; exit 1; }
echo "the label gaming cannot be reused, and nothing was committed (good)"

step "verified contacts: private until published; whoever proves a number last holds it"
# The hub writes codes to an outbox file instead of sending them.
code() { python3 -c "import sys,json,re;m=[json.loads(l) for l in open('$D/outbox.jsonl') if json.loads(l)['to']==sys.argv[1]];print(re.search(r'\\b\\d{6}\\b',m[-1]['body']).group())" "$1"; }
$K --home "$D/ada" contact add Ada@Example.com
$K --home "$D/ada" contact confirm ada@example.com "$(code mailto:ada@example.com)"
if $K --home "$D/bob" contact lookup ada@example.com 2>/dev/null; then echo "FAIL: a private contact was looked up"; exit 1; fi
echo "private: nobody can look it up (good)"
$K --home "$D/ada" contact publish ada@example.com
$K --home "$D/bob" contact lookup ada@example.com | python3 -c "import sys,json;r=json.load(sys.stdin);assert r['did']==open('$D/ada.did').read().strip(),r;print('published: held by',r['did'])"
$K --home "$D/ada" contact unpublish ada@example.com
if $K --home "$D/bob" contact lookup ada@example.com 2>/dev/null; then echo "FAIL: withdrawn contact still public"; exit 1; fi
echo "withdrawn (good)"
$K --home "$D/ada" contact add "+1 555 555 0100"
$K --home "$D/ada" contact confirm +15555550100 "$(code tel:+15555550100)"
$K --home "$D/bob" contact add +15555550100
$K --home "$D/bob" contact confirm +15555550100 "$(code tel:+15555550100)"
$K --home "$D/ada" contact list | python3 -c "import sys,json;c=[x['address'] for x in json.load(sys.stdin)['contacts']];assert c==['mailto:ada@example.com'],c;print('Ada keeps',c,'and lost the number to Bob (good)')"

step "delegation: Ada lets Bob read invoices on her behalf"
DT=$($K --home "$D/ada" delegate --to bob --action 'Query.*' --action 'Invoice.read')
$K --home "$D/bob" login --delegation "$DT" --aud api://invoices
$K --home "$D/bob" whoami --aud api://invoices | python3 -c "import sys,json;c=json.load(sys.stdin);print('sub=',c['sub'],'\nact=',c['act'],'\ncap=',c['cap'])"

step "an agent swarm: a parent agent device certifies short-lived children, and the key log never changes (spec §3.2.1)"
$K --home "$D/ada" device add --name swarm --kind agent --out "$D/swarm.json" > "$D/swarm.dev"
SWARM=$(cat "$D/swarm.dev")
$K --home "$D/swarm" device import "$D/swarm.json" --keystore file
kel_len() { curl -sf "$KITH_HUB/v1/kel/$(cat "$D/ada.did")" | python3 -c "import sys,json;print(len(json.load(sys.stdin)))"; }
KEL_BEFORE=$(kel_len)
# Each child makes its own key, and only the public half goes to the parent. A child needs no home.
PUB1=$($K agent key --out "$D/child1.key")
PUB2=$($K agent key --out "$D/child2.key")
GRANT1=$($K --home "$D/swarm" agent certify --key "$PUB1" --label worker-1 --ttl 600)
GRANT2=$($K --home "$D/swarm" agent certify --key "$PUB2" --label worker-2 --ttl 600)
T1=$($K agent login --key "$D/child1.key" --grant "$GRANT1" --aud api://invoices)
T2=$($K agent login --key "$D/child2.key" --grant "$GRANT2" --aud api://invoices)
python3 - "$T1" "$T2" "$SWARM" "$(cat "$D/ada.did")" <<'PY'
import sys,json,base64
def claims(t):
    p=t.split(".")[1]; return json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4)))
a,b=claims(sys.argv[1]),claims(sys.argv[2])
assert (a["inst"],b["inst"])==("worker-1","worker-2"),(a.get("inst"),b.get("inst"))
for c in (a,b):
    assert c["sub"]==sys.argv[4] and c["dev"]==sys.argv[3] and c["aal"]==1 and "agent" in c["amr"],c
print("two instances of device",sys.argv[3],"signed in as",a["inst"],"and",b["inst"],"| aal",a["aal"],"| amr",a["amr"])
PY
test "$(kel_len)" = "$KEL_BEFORE" || { echo "FAIL: certifying children wrote to the key log"; exit 1; }
echo "the key log still has $KEL_BEFORE events (good)"
# An instance signs with its own key, and the token it signed in with is bound to that key.
printf 'reboot pi-7' | $K agent sign --key "$D/child1.key" --grant "$GRANT1" --context zeroflip/msg > "$D/child1.sig"
$K agent login --key "$D/child1.key" --grant "$GRANT1" --aud zeroflip 2>/dev/null > "$D/child1.jwt"
check_pair "$D/child1.sig" "$D/child1.jwt" zeroflip/msg 'reboot pi-7'
# So does the agent device itself, with its session key.
printf 'reboot pi-7' | $K --home "$D/swarm" sign --session --context zeroflip/msg > "$D/swarm.sig"
$K --home "$D/swarm" token zeroflip --bound > "$D/swarm.jwt"
check_pair "$D/swarm.sig" "$D/swarm.jwt" zeroflip/msg 'reboot pi-7'
# The key file is not the key to hand over, a person's device is not an agent device, and a
# grant is for the key it names.
refused() { # refused <why> <command…>: the command must fail, and say why
  local why=$1 out; shift
  if out=$("$@" 2>&1); then echo "FAIL: $why: it was accepted"; exit 1; fi
  grep -q "$why" <<<"$out" || { echo "FAIL: refused, but not for '$why': $out"; exit 1; }
}
refused "private key" $K --home "$D/swarm" agent certify --key "$(cat "$D/child1.key")" --label worker-3
refused "not an agent device" $K --home "$D/ada" agent certify --key "$PUB1" --label worker-3
refused "instance label" $K --home "$D/swarm" agent certify --key "$PUB1" --label "worker 3"
refused "a grant lasts" $K --home "$D/swarm" agent certify --key "$PUB1" --label worker-3 --ttl 90000
refused "certifies another key" $K agent login --key "$D/child2.key" --grant "$GRANT1" --aud api://invoices
echo "private keys, person's devices, odd labels, long grants and borrowed grants are all refused (good)"
$K --home "$D/ada" device revoke "$SWARM"
if $K agent login --key "$D/child1.key" --grant "$GRANT1" --aud api://invoices 2>/dev/null; then echo "FAIL: a child of a revoked device signed in"; exit 1; fi
if $K agent login --key "$D/child2.key" --grant "$GRANT2" --aud api://invoices 2>/dev/null; then echo "FAIL: a child of a revoked device signed in"; exit 1; fi
echo "revoking the parent device ended both children at once (good)"

step "revoke the phone; its sessions stop working"
PHONE=$(python3 -c "import json;print(json.load(open('$D/phone.json'))['device']['id'])")
$K --home "$D/ada" device revoke "$PHONE"
rm -f "$D/phone/identity.json.tmp"
python3 - "$D/phone/identity.json" <<'PY'
import json,sys; p=sys.argv[1]; v=json.load(open(p)); v["tokens"]={}; json.dump(v,open(p,"w"))
PY
if $K --home "$D/phone" login --aud api://invoices 2>/dev/null; then echo "FAIL: revoked device logged in"; exit 1; fi
echo "revoked device refused (good)"

step "whoami --full: the log, devices and recovery in one view; this machine's recovery keys are the ones next commits to"
$K --home "$D/ada" whoami --full | PHONE="$PHONE" SWARM="$SWARM" python3 -c "
import os,sys,json
v=json.load(sys.stdin)
kinds=[e['kind'] for e in v['events']]
assert kinds[0]=='inception' and 'add_device' in kinds and kinds[-1]=='revoke_device',kinds
assert sorted(v['state']['revoked'])==sorted([os.environ['PHONE'],os.environ['SWARM']]),v['state']['revoked']
assert len(v['state']['devices'])==1,list(v['state']['devices'])
r=v['recovery']
assert r['totp']['enrolled'] is True and r['cosigner'] is None and r['rotations']==[],r
m=r['this_machine']
assert m['matches_next'] is True and len(m['held_here'])==3,m
assert [k['role'] for k in v['this_machine']['keys']].count('recovery')==3
print('events',kinds,'| devices',list(v['state']['devices']),'| revoked',v['state']['revoked'],'| paper keys held here:',len(m['held_here']),'(match next)')"
curl -sf "$KITH_HUB/v1/profile/$(cat "$D/ada.did")" | python3 -c "
import sys,json
v=json.load(sys.stdin)
assert 'sessions' not in v and 'token' not in v and 'totp' not in v['recovery'] and 'cosigner' not in v['recovery'],list(v)
print('public profile: no token needed,',len(v['events']),'events, nothing the hub alone holds')"

step "recovery: make the hub's TOTP-gated co-signer a recovery signer, then recover with 1 paper key + TOTP"
$K --home "$D/ada" rotate --add-cosigner
# Lose all but one recovery key: drop them from identity.json and, on macOS, from the keychain.
python3 - "$D/ada/identity.json" <<'PY' | while read -r acct; do [[ "$(uname)" == Darwin ]] && security delete-generic-password -s kith -a "$acct" >/dev/null 2>&1 || true; done
import json,sys; p=sys.argv[1]; v=json.load(open(p)); lost=v["recovery"][1:]; v["recovery"]=v["recovery"][:1]; json.dump(v,open(p,"w"))
for k in lost: print(v["did"]+"/"+k["id"])
PY
echo "(deleted all but one of the local recovery keys)"
if $K --home "$D/ada" rotate 2>/dev/null; then echo "FAIL: rotated without enough signers"; exit 1; fi
echo "one key alone cannot rotate (good)"
sleep $((31 - $(date +%s) % 30))
$K --home "$D/ada" rotate --revoke-devices --totp "$($K totp code "$SECRET")"
$K --home "$D/ada" status | python3 -c "import sys,json;s=json.load(sys.stdin);print('seq',s['seq'],'devices',s['devices'],'revoked',s['revoked'])"

step "after recovery the public profile shows both rotations; the last took two signers of the policy it revealed"
# revoke-devices ended this machine's own device, so there is no token for whoami; the public view needs none.
curl -sf "$KITH_HUB/v1/profile/$(cat "$D/ada.did")" | python3 -c "
import sys,json
def strings(x):
    if isinstance(x,str): yield x
    elif isinstance(x,dict): yield from (s for v in x.values() for s in strings(v))
    elif isinstance(x,list): yield from (s for v in x for s in strings(v))
v=json.load(sys.stdin)
rs=v['recovery']['rotations']
assert v['events'][-1]['kind']=='rotate' and len(rs)==2,(v['events'][-1]['kind'],len(rs))
last=rs[1]
assert last['revoked_devices'] is True and len(last['signers'])==2,last
assert set(last['signers'])<=set(strings(last['rotation'])),last
print('rotations at seq',[x['seq'] for x in rs],'| the last revoked every device and was signed by',len(last['signers']),'of its policy')"

step "an org made in a terminal adds a server, then lets either one approve changes (spec §7.13, §1.5)"
# Carol stands in for an org whose root moves into a server's TPM: the server joins as a
# device, makes a manage key there (`keys new-manage --tpm` on a Linux machine with a
# TPM; a software key here), and a rotation makes the manage policy "that key OR the
# laptop's own device key".
$K --home "$D/carol" init --keystore file --device-name laptop > "$D/carol.did" 2>/dev/null
CAROL=$(cat "$D/carol.did")
$K --home "$D/server" device join --hub "$KITH_HUB" --keystore file --name server --did "$CAROL" --no-open --yes 2> "$D/join.log" &
JOIN=$!
LINK=""
for _ in $(seq 100); do LINK=$(grep -o "$KITH_HUB/join/[A-Za-z0-9_-]*" "$D/join.log" | head -1 || true); [[ -n "$LINK" ]] && break; sleep 0.1; done
[[ -n "$LINK" ]] || { echo "FAIL: no join link: $(cat "$D/join.log")"; exit 1; }
# Carol has no browser session: her terminal claims the request with a hub token and
# approves it with the manage key it holds.
$K --home "$D/carol" device approve "$LINK" --yes
wait $JOIN
if $K --home "$D/server" device add --name extra --kind software --out "$D/extra.json" 2>/dev/null; then echo "FAIL: a device that does not manage signed as manage"; exit 1; fi
echo "the server can't sign as manage yet (good)"
MK=$($K --home "$D/server" keys new-manage)
$K --home "$D/carol" rotate --manage-threshold 1 --manage "$MK" --manage laptop
$K --home "$D/server" manage show | python3 -c "
import sys,json
m=json.load(sys.stdin); p=m['policy']
assert p['threshold']==1 and len(p['of'])==2,p
names=sorted(str(s['name']) for s in m['signers'])
assert names==['None','laptop'],names
print('manage:',m['manage'])"
$K --home "$D/carol" keys list | python3 -c "import sys,json;ks=json.load(sys.stdin)['keys'];assert not any(k['role']=='manage' for k in ks),ks;print('the old manage key is gone from the laptop')"
$K --home "$D/server" device add --name extra --kind software --out "$D/extra.json" >/dev/null
$K --home "$D/carol" device add --name extra2 --kind software --out "$D/extra2.json" >/dev/null
curl -sf "$KITH_HUB/v1/kel/$CAROL" | python3 -c "
import sys,json
kel=json.load(sys.stdin); mk='$MK'
adds=[e for e in kel if e['kind']=='add_device' and e['device']['name'] in ('extra','extra2')]
assert len(adds)==2,[e['kind'] for e in kel]
assert mk in [s['signer'] for s in adds[0]['sigs']],adds[0]['sigs']
print('the server signed one change as manage, the laptop the next')"

step "org page: a member drafts a change on the hub, and only the org's keys put it in force (spec §8.6.1)"
# The hub names Carol's org, so it restarts with --org (same data directory). It also
# takes an admin token now, for the org queue below.
OPS=ops-secret
kill "$HUB"; wait "$HUB" 2>/dev/null || true
$K hub serve --addr 127.0.0.1:$PORT --data "$D/hub" --bundle "$D/bundle.json" --contact-outbox "$D/outbox.jsonl" --org "carol-co=$CAROL" --admin-token "$OPS" > "$D/hub.log" 2>&1 &
HUB=$!
for _ in $(seq 50); do curl -sf "$KITH_HUB/.well-known/jwks.json" >/dev/null && break; sleep 0.1; done
BOB=$(cat "$D/bob.did")
printf '{"version":1,"groups":{"staff":{"members":["%s"]}},"roles":{"god":{"members":["%s"]}},"policies":""}' "$BOB" "$BOB" > "$D/carol-bundle.json"
$K --home "$D/carol" policy publish "$D/carol-bundle.json" >/dev/null
TOK=$($K --home "$D/bob" token)
curl -sf -H "authorization: Bearer $TOK" "$KITH_HUB/v1/orgs/carol-co" | python3 -c "import sys,json;v=json.load(sys.stdin);assert v['viewer']['can_edit'] and v['viewer']['groups']==['staff'],v['viewer'];print('bob sees carol-co as',v['viewer']['groups'],v['viewer']['roles'])"
ADA=$(cat "$D/ada.did")
DRAFT=$(curl -sf -H "authorization: Bearer $TOK" -H 'content-type: application/json' \
  -d "{\"bundle\":{\"version\":1,\"groups\":{\"staff\":{\"members\":[\"$BOB\",\"$ADA\"]}},\"roles\":{\"god\":{\"members\":[\"$BOB\"]}},\"policies\":\"\"}}" \
  "$KITH_HUB/v1/orgs/carol-co/drafts")
URL=$(python3 -c "import sys,json;print(json.loads(sys.argv[1])['url'])" "$DRAFT")
DRAFT_ID=$(python3 -c "import sys,json;print(json.loads(sys.argv[1])['id'])" "$DRAFT")
# Approving as anyone but the org is refused before anything is signed.
if $K --home "$D/bob" org approve "$URL" --yes 2>/dev/null; then echo "FAIL: bob approved carol-co's draft"; exit 1; fi
$K --home "$D/carol" org approve "$URL" --yes
curl -sf -H "authorization: Bearer $TOK" "$KITH_HUB/v1/orgs/carol-co/drafts/$DRAFT_ID" | python3 -c "import sys,json;d=json.load(sys.stdin);assert d['state']=='applied',d['state'];print('draft',d['state'])"
curl -sf -H "authorization: Bearer $TOK" "$KITH_HUB/v1/orgs/carol-co" | python3 -c "
import sys,json;v=json.load(sys.stdin);m=v['bundle']['groups']['staff']['members']
assert '$ADA' in m,m;print('staff now has',len(m),'members; policy at seq',v['policy']['seq'])"
if $K --home "$D/carol" org approve "$URL" --yes 2>/dev/null; then echo "FAIL: a draft was applied twice"; exit 1; fi
echo "an applied draft can't be signed again (good)"

step "a new org asks to be named, and the hub's operator approves it from the queue (spec §8.6.2)"
$K --home "$D/acme" init --keystore file --device-name server > "$D/acme.did" 2>/dev/null
ACME=$(cat "$D/acme.did")
$K --home "$D/acme" publish
refused "is taken" $K --home "$D/acme" org register --name carol-co
REQ=$($K --home "$D/acme" org register --name acme --note "Anvils, since 1949." | python3 -c "import sys,json;r=json.load(sys.stdin);assert r['state']=='pending',r;print(r['id'])")
refused "request open" $K --home "$D/acme" org register --name acme-two
test "$(curl -s -o /dev/null -w '%{http_code}' "$KITH_HUB/orgs/acme")" = 404 || { echo "FAIL: acme has a page before anyone approved it"; exit 1; }
# Bob is no operator; the operator's admin token is.
refused "hub-admin" $K --home "$D/bob" org queue
$K --home "$D/bob" org queue --admin-token "$OPS" | python3 -c "
import sys,json
q=json.load(sys.stdin)['requests']
r=[x for x in q if x['id']=='$REQ'][0]
c={k['check']:k['ok'] for k in r['checks']}
assert r['name']=='acme' and r['did']=='$ACME' and r['note']=='Anvils, since 1949.',r
assert c=={'kel':True,'name':True,'domain':False,'manage':False,'policy':False},c
print('queue: acme waits, with checks',c)"
$K --home "$D/bob" org authorize "$REQ" --admin-token "$OPS" | python3 -c "import sys,json;r=json.load(sys.stdin);assert r['state']=='approved' and r['decided_by']=='admin-token',r;print('approved:',r['url'])"
test "$(curl -s -o /dev/null -w '%{http_code}' "$KITH_HUB/orgs/acme")" = 200 || { echo "FAIL: no page for acme after approval"; exit 1; }
curl -sf "$KITH_HUB/v1/profile/$ACME" | python3 -c "import sys,json;o=json.load(sys.stdin)['org'];assert o['name']=='acme' and o['source']=='registered',o;print('acme profile: a verified org,',o['page'])"
$K --home "$D/acme" org requests | python3 -c "import sys,json;r=json.load(sys.stdin)['requests'][0];assert r['state']=='approved',r;print('acme reads its request:',r['state'])"

step "all CLI flows passed"
