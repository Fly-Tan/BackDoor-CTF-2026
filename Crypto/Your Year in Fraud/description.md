# Your Year in Fraud

- **Category:** Crypto
- **Points:** 467
- **Solves:** 132
- **Challenge ID:** 30
- **Attribution:** Author: Erinyes
- **CTFd URL:** https://backdoor.infoseciitr.in/challenges/30

## Description

It's end of year at VeritasAI. 
The security team shipped FraudGuard Wrapped 2026 - a zero-knowledge ML circuit that proves fraud classifications without leaking model weights. Before the launch, an engineer ran an automated debloating pass to trim proof time. One range check was removed. No one audited the diff. 
You have the circuit, the proving key, and a transaction the model classified as BENIGN. Produce a valid proof that claims MALICIOUS.

Download challenge files: https://huggingface.co/datasets/ereinyes/public/tree/main

## Connection info

```text
nc 136.71.32.116 6001
```

## Provided files

- [`files/ghostneuron_public.zip`](files/ghostneuron_public.zip) — 124,005,123 bytes (downloaded from the Hugging Face dataset linked in the description)
