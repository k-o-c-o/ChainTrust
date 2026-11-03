# ChainTrust

A tamper-evident audit chain for ML forensic verdicts. The active Streamlit
dashboard stores uploaded evidence and feature JSON in authenticated encrypted
case files. The command-line `app.py` stores the selected evidence too (with
an empty feature JSON, because its classification is entered manually).

## Setup

1. Use a Python virtual environment and install `streamlit`, `cryptography`,
   `numpy`, `pandas`, `scikit-learn`, `joblib`, `pyarrow`, and `pytest` (pytest
   is needed only for the original test suite). From a Git checkout, run
   `git lfs pull`. The `models/*.joblib` entries in a ZIP downloaded without
   Git LFS are *pointers*, not working models. Obtain the real trusted model
   files or train them with `python ml_model.py` after installing `pyarrow`.
2. Generate one persistent, random case key and keep it in a secret manager.
   For example, `python -c "import base64,secrets;print(base64.b64encode(secrets.token_bytes(32)).decode())"`.
   Set environment variable `CHAINTRUST_CASE_KEY` to that output in **every**
   process that creates or restores cases. Do not add it to the repo or log.
   Back up this key separately: loss of it makes stored cases unreadable.
3. New audit records require `keys/signing_private.pem`. If starting an empty
   deployment, run `python -c "from audit_chain import generate_signing_keys;
   generate_signing_keys()"` from the project directory. Keep the private key
   outside the repository and restrict access to it. The private key included
   in the original distributed ZIP has been exposed; rotate it for any real
   deployment. Historical signed records need the old public key to remain
   verifiable, so plan signing-key migration before replacing that key in an
   existing log. Do not discard existing signed logs or their public key.
4. Run `streamlit run dashboard_secure.py` from the repository root. Keep
   `secure_cases/`, the audit log, and signing keys in access-controlled
   deployment storage. Uploaded files are limited to 25 MiB each because the
   current interface reads each entire upload into memory.

## Storage and retrieval

The dashboard computes the evidence hash and verdict, encrypts the evidence
and feature JSON together with AES-256-GCM, and stores
`secure_cases/<case_id>.ct`. Its signed audit record contains the case ID,
encryption format version, evidence hash, and SHA-256 digest of the encrypted
file. Decryption checks the chain, signatures, anchors, encrypted-file digest,
AEAD authentication, and recovered evidence hash before returning bytes.

An authorised operator with access to the deployment key and case files can
restore a case from the repository root:

```bash
mkdir restored_cases
python restore_case.py YOUR_32_CHARACTER_CASE_ID restored_cases
```

This creates `<case_id>.evidence` and `<case_id>.features.json` without
overwriting existing files. The restored files contain plaintext; protect
and remove them according to your evidence-handling policy. The public web
dashboard does not expose a decryption control. The server and this CLI must
be access controlled separately; possession of the encryption key gives
decryption capability.

The log still exposes its existing metadata (filename, classification, score,
etc.). Encryption does not authenticate the source of user-supplied feature
JSON, establish that it was extracted from the accompanying evidence, or
protect data in memory during analysis. The existing `chain_anchors.log` is
local and writable, so it is not an independent external anchor. Concurrent
writes to the JSON audit log require a single-writer deployment or a separate
transactional storage implementation.

Run the focused tests with `python -m unittest discover -s tests -p test_case_encryption.py`.
