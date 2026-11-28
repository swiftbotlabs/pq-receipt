# Check a release in CI

Sign a release file once (with QoreX on the web page, or `npm run receipt -- stamp dist/app.tar.gz` with your own key), then make CI
refuse to publish anything that does not carry that receipt:

```yaml
# .github/workflows/release.yml (excerpt)
- uses: swiftbotlabs/pq-receipt@master
  with:
    file: dist/app.tar.gz
    signer: "0xf0b48e8350ea03f975315703a2b7e568eae651d9"   # your QoreX account (qor1... = 0x..., same 20 bytes)
```

The step is read-only (public testnet RPC, no key, no secrets). It looks up every receipt for the file's SHA-256, re-verifies each
ML-DSA-87 signature from the chain's event data, and fails unless one comes from the expected signer with a key it still uses: a
tampered artifact, a receipt from someone else, or a revoked key all stop the release.

What the step runs, so you can run it by hand:
```bash
EXPECT_SIGNER=0xf0b48e8350ea03f975315703a2b7e568eae651d9 npm run receipt -- verify docs/samples/release-notes-v2.txt   # passes
EXPECT_SIGNER=0x428c437b8654049a4dE94f522c52588bE2808d8d npm run receipt -- verify docs/samples/release-notes-v2.txt   # fails: wrong signer
```
This repository runs the action on GitHub-hosted runners on every push: `.github/workflows/release-gate.yml` (one job that must pass,
two that must be blocked: wrong signer, one changed byte).
Runs: https://github.com/swiftbotlabs/pq-receipt/actions/workflows/release-gate.yml (first run, 28 Nov 2026, all 5 jobs green:
https://github.com/swiftbotlabs/pq-receipt/actions/runs/46110983901). The gate's last log line says `PASSED: ...` or
`BLOCKED: <why>` (GitHub shows step logs to signed-in users).
