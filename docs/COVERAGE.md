# Test coverage (forge coverage)

`forge coverage --report summary`, 2026-12-02, forge Version: 1.8.5: 56 tests (unit, revoke, and a 4,096-call invariant run), 0 failed.

| File | % Lines | % Statements | % Branches | % Funcs |
| --- | --- | --- | --- | --- |
| **src/ReceiptBook.sol** (the contract) | **100.00% (67/67)** | **100.00% (98/98)** | **100.00% (13/13)** | **100.00% (16/16)** |
| test/ReceiptBook.t.sol (test helpers) | 71.43% (20/28) | 60.53% (23/38) | 50.00% (2/4) | 100.00% (11/11) |
| script/ReceiptBook.s.sol (deploy script, not run by tests) | 0.00% (0/6) | 0.00% (0/6) | N/A | 0.00% (0/1) |

Every line and branch of the contract runs in the tests, including each of its revert paths. The precompiles 0x0a01 / 0x0a02 are mocked in the tests (Foundry has no
QoreChain precompiles); the real ones are exercised on testnet (see "On testnet" and docs/REFUSALS.json).
Reproduce: `forge coverage --report summary`.
