# Kgaga v0.7.0 — Runtime Integration (Increments 001–002)

The first increment provides the **deliberately synthetic-only** `kgaga demo-sentinel --synthetic` command. This integrates existing components without enabling them on the Gateway: create private ephemeral Ledger journal/checkpoint files, record five synthetic denied credential attempts through `audit.Recorder` and `ledger.AuditBridge`, detect one advisory Sentinel threshold crossing, create an incident, acknowledge it, resolve it, verify the checkpoint and reconstruct the incident following clean journal reopen. The CLI prints an aggregate JSON summary with no credential values, key material, IDs or file paths. Both keys and all runtime files are kept only in an ephemeral temporary directory and cleaned up automatically.

This exercise does **not** instantiate a real AI agent, run the Gateway, issue a real credential, protect any live upstream, perform an external delivery, anchor a checkpoint outside its host, authenticate an operator, or test actual crash recovery. The trusted expected Head is kept only in the same process, and the separate checkpoint remains local. All operations are simulated and advisory. There is no automatic suspension or revocation.

Run:
```bash
go build -o kgaga ./cmd/kgaga
./kgaga demo-sentinel --synthetic
```

Expected output fields: `mode=synthetic`, `advisory_signals=1`, `incident_transitions=3`, `verified_ledger_records=8`, `recovered_state=resolved`, `notifications_sent=0`, `production_configured=false`.

## Increment 002 — offline read-only Ledger inspection

Use `./kgaga ledger-inspect --help` or `./kgaga ledger-inspect -h` to display flags **without requiring keys, journals or checkpoints**. Help does not perform an inspection.

`kgaga ledger-inspect` checks the complete HMAC journal and separately authenticated local checkpoint against an **independently retained expected Head**. It requires a stopped/quiescent Ledger, and refuses to inspect when either writer lock exists. It opens the journal and checkpoint read-only without creating/removing locks, performing repair, truncating data, or exposing event payloads. A successful response is a minimal JSON statement of verified stream ID, record count, checkpoint match and read-only status. Failures exit nonzero without displaying keys or event contents.

Required command:
```bash
./kgaga ledger-inspect \
  --journal-dir /private/offline/journal \
  --checkpoint-dir /private/offline/checkpoint \
  --chain-key-file /private/keys/chain.hex \
  --witness-key-file /private/keys/witness.hex \
  --expected-head-file /private/trusted/expected.json
```

These paths are **illustrative**, not files created by Kgaga or paths to run unmodified. Both key files must each contain exactly 64 lowercase hexadecimal characters, optionally ending with a newline, and be protected regular 0600 files. Use **different** chain and witness keys. The expected-head file must be protected 0600 canonical JSON generated from the externally retained `ledger.Head` representation (field names `StreamID`, `Sequence`, `MAC`; lower-case stream/MAC hexadecimal), optionally ending with a newline. None of these trust files may be inside the journal or checkpoint directories. The expected Head must be obtained independently and must **not** be copied from the possibly compromised journal/checkpoint being inspected.

No tool command is provided for generating or exporting real key material or a trusted Head. The synthetic demo does not preserve its files, by design; it cannot be inspected afterward. This command is meant for explicitly provisioned, **offline test fixtures** until an operator-supported custody and trusted-checkpoint workflow exists.

This inspector verifies a quiescent local snapshot only. It does not guarantee atomic snapshot isolation against privileged concurrent writers, protect memory from local privilege compromise, establish remote attestation or independently store a rollback-resistant checkpoint. Filesystem permissions and identity checks are defense-in-depth and not a sandbox. Do not use on an active production journal or remove a crash lock to make the check pass.

## Next increments

- Operator-supported trust-file provisioning and safe offline inspection workflow, without automatically recovering locks
- Controlled single-host runtime wiring of audit and Sentinel, with safe startup and shutdown plus deliberate fail-closed behaviour
- Operator identity, checkpoint trust and documented recovery boundaries
- Isolated Gateway test with synthetic agents and safe failure injection

No production deployment, release tag or main merge is authorised.
