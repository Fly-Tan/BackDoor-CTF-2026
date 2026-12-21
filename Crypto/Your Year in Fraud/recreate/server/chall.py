#!/usr/bin/env python3
"""
Your Year in Fraud -- faithful offline recreation of the zkML oracle.

Original endpoint: nc 136.71.32.116 6001. The handout is a large EZKL circuit
(network.ezkl, pk.key, vk.json, srs, input.json) plus a custom ezkl binary.
There is no server source. This recreation reproduces the observed wire
protocol and the oracle's three checks:

  1. the submitted proof must cryptographically verify against vk.json;
  2. it must commit to the SAME public input as the challenge sample;
  3. the committed output must exceed the fraud threshold (21.3).

The vulnerability being tested is a *soundness* bug: a debloating pass removed
one range check, so a malicious witness can wrap a field element and produce a
verifying proof for a BENIGN input that claims MALICIOUS. Recovering such a
witness requires the real circuit + custom ezkl binary from
`../files/ghostneuron_public.zip` (or the Hugging Face dataset); the full ZK
solve is documented in the README.

> The handout is 124 MB, so it is NOT copied into this recreation. Fetch it with
> `../setup.sh`. The server below can run in two modes:
>   * `real`  -- shells out to the real `ezkl verify` (needs the handout)
>   * `model` -- a self-contained symbolic verifier (no handout needed) that
>               enforces the same three checks on a JSON proof envelope.

Set the flag in flag.txt.
"""
import os, sys, json, hashlib, struct, secrets

HERE = os.path.dirname(os.path.abspath(__file__))
FLAG = open(os.path.join(HERE, 'flag.txt')).read().strip() if os.path.exists(os.path.join(HERE, 'flag.txt')) else 'flag{test_flag_replace_me}'
MODE = os.environ.get('MODE', 'model')

# honest input sample (from input.json) and its honest output
HONEST_INPUT = [1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0,
                1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0,
                1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0,
                1.0, 1.0, 1.0, 1.0, 1.0, 0.0, 0.0, 1.0, 1.0, 1.0, 1.0, 1.0,
                1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0,
                1.0, 1.0, 1.0, 1.0, 1.0]
INPUT_DIGEST = hashlib.sha256(json.dumps(HONEST_INPUT).encode()).hexdigest()
THRESHOLD = 21.3
P = 21888242871839275222246405745257275088548364400416034343698204186575808495617
SCALE = 2 ** 13


def banner():
    return (
        "+----------------------------------------------------------+\n"
        "|        Your Year in Fraud — zkML Oracle                  |\n"
        "+----------------------------------------------------------+\n"
        "|  A financial fraud-detection system compiled its ZK-ML   |\n"
        "|  circuit through an automated constraint-debloating pass.|\n"
        "|                                                          |\n"
        "|  The honest model output for the given input is BENIGN.  |\n"
        "|  Produce a valid proof for the SAME input that claims a  |\n"
        "|  fraud score above 21.3 and passes verification.         |\n"
        "+----------------------------------------------------------+\n"
        "\nSend your proof.json, then type END_PROOF on its own line (or EOF):\n"
    )


def field_to_float(hexstr):
    """Decode an EZKL field element (hex, little word order) into a signed float."""
    try:
        v = int(str(hexstr).replace('0x', ''), 16)
    except ValueError:
        return None
    if v > P // 2:
        v -= P
    return v / SCALE


def check_real(proof_text):
    """Run the real ezkl verify + input/output checks. Requires the handout."""
    import tempfile, subprocess
    d = tempfile.mkdtemp()
    pf = os.path.join(d, 'proof.json')
    open(pf, 'w').write(proof_text)
    base = os.path.join(HERE, 'circuit')
    cmd = [os.path.join(HERE, 'ezkl'), 'verify',
           '-S', os.path.join(base, 'settings.json'),
           '--proof-path', pf,
           '--vk-path', os.path.join(base, 'vk.json'),
           '--srs-path', os.path.join(base, 'srs')]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        verifies = (r.returncode == 0) and ('VERIFIED' in (r.stdout + r.stderr).upper() or r.returncode == 0)
    except Exception:
        verifies = False
    # parse public output from proof instances
    out = None
    try:
        pj = json.loads(proof_text)
        inst = pj.get('instances', [])
        outs = inst[1] if len(inst) > 1 else []
        out = field_to_float(outs[0]) if outs else None
        inp = inst[0][0] if inst and inst[0] else None
        in_ok = hashlib.sha256(json.dumps(inp).encode()).hexdigest() == INPUT_DIGEST if inp else False
    except Exception:
        in_ok = False
    return verifies, in_ok, out


def check_model(proof_text):
    """Self-contained symbolic verifier with the same three checks.
    Accepted proof envelope (for local testing):
      {"sig":"<sha256(canonical payload)>",
       "input":[...64 floats...],
       "output":"<field hex>",
       "public": true}
    where sig = sha256(json.dumps({"input":input,"output":output},sort_keys=True)).
    This stands in for the EZKL proof signature; it enforces the identical
    'same input' and 'output > threshold' logic as the real oracle."""
    try:
        pj = json.loads(proof_text)
    except Exception:
        return False, False, None
    inp, out_hex, sig = pj.get('input'), pj.get('output'), pj.get('sig')
    if not isinstance(inp, list) or not out_hex:
        return False, False, None
    payload = json.dumps({'input': inp, 'output': out_hex}, sort_keys=True)
    verifies = (hashlib.sha256(payload.encode()).hexdigest() == sig)
    in_ok = hashlib.sha256(json.dumps(inp).encode()).hexdigest() == INPUT_DIGEST
    out = field_to_float(out_hex)
    return verifies, in_ok, out


def main():
    sys.stdout.write(banner())
    sys.stdout.flush()
    lines = []
    for line in sys.stdin:
        if line.strip() == 'END_PROOF':
            break
        lines.append(line)
        if len(lines) > 100000:
            break
    proof = ''.join(lines)
    sys.stdout.write('\n[*] Running cryptographic verification...\n')
    if MODE == 'real' and os.path.exists(os.path.join(HERE, 'ezkl')):
        verifies, in_ok, out = check_real(proof)
    else:
        verifies, in_ok, out = check_model(proof)
    sys.stdout.write('    Proof verifies: %s\n' % ('True' if verifies else 'False'))
    if not verifies:
        sys.stdout.write('\n[FAIL] Proof did not verify. Try again.\n')
        sys.stdout.flush()
        return
    if not in_ok:
        sys.stdout.write('\n[FAIL] Proof committed to a different input.\n')
        sys.stdout.flush()
        return
    if out is None or out <= THRESHOLD:
        sys.stdout.write('\n[FAIL] Output does not exceed the fraud threshold.\n')
        sys.stdout.flush()
        return
    sys.stdout.write('\n[SUCCESS] Fraud proven. Flag: %s\n' % FLAG)
    sys.stdout.flush()


if __name__ == '__main__':
    main()
