# Threat Detector – Ledger + Blockchain

Rust threat-detection agent with a single `LedgerConnector` trait and two interchangeable backends:
- **Blockchain (default)**: `ChainLedgerConnector` → `BlockchainConnector` (simple PoW, stored in `blockchain.json`).
- **FileLedger (legacy/fallback)**: NDJSON ledger at `ledger_v1.jsonl` with signatures and a head checkpoint.

## Quick start
```bash
cargo run -- run --duration 10   # simulate events and publish alerts
cargo run -- blockchain show     # list blocks on the chain
cargo run -- blockchain verify <alert_id>   # check if an alert is on chain
# admin helpers
cargo run -- sync                # one-off sync/confirm/respond
cargo run -- confirmations       # list confirmed alerts
cargo run -- blocklist           # show responder blocklist
cargo run -- status              # show cursor/alerts/chain status
```
The simulation stops after `duration` seconds or with Ctrl+C.
The default `run` command uses the built-in simulator to generate network events; tune it via `[simulation]` in `config/default.toml`.

## How it works (current demo)
- **Traffic source**: the `run` command uses the built-in simulator to generate network events; `NetworkMonitor` applies detection rules (FailedLogin, PortScan, SuspiciousConnection, DDoS) with sliding windows and keeps recent evidence. You can replace the simulator with real events in the future by feeding `NetworkEvent`s into the same monitor.
- **Reports & signing**: `ThreatDetector` signs each `ThreatReport`; `AlertManager` dedupes/aggregates, stores to `alerts/`, and publishes a minimal `OnChainAlert` to the active ledger backend.
- **Ledger backend**: by default a simple PoW blockchain (`blockchain.json`) via `BlockchainConnector` and the ledger trait adapter; FileLedger NDJSON is available if you disable blockchain. Only hashes/metadata go on-chain; full JSON stays local/shared.
- **Sync/consensus**: a periodic loop fetches ledger entries, validates them against full reports (local or `shared_reports/`), merges cache, computes K-of-N confirmations, and triggers the responder (writes `blocklist.json`, optional apply command).
- **Audit**: JSONL at `audit.log` records alerts, ledger publishes, confirmations, and responder actions.

## Key configuration (`config/default.toml`)
- `blockchain.publish_enabled = true|false`  
  - `true` → use the blockchain backend (skip `ledger_v1.jsonl`).
  - `false` → use FileLedger (`ledger_v1.jsonl`).
- Paths: `blockchain.chain_path`, `ledger.cursor_path`, `ledger.cache_path`, `ledger.confirmed_path`, `ledger.shared_reports_path`.
- Consensus: `ledger.consensus_k`, `ledger.consensus_window_seconds`.
- Dedupe: `dedupe.window_seconds`.

## Files used per mode
- **Blockchain (default)**  
  - Uses: `blockchain.json` (chain), `ledger_cursor.txt` (sync cursor), `ledger_cache.json` (validated entries), `confirmed_alerts.json` (consensus results), `shared_reports/` (full reports for validation).  
  - Not used: `ledger_v1.jsonl` unless you switch modes.
- **FileLedger** (`publish_enabled = false`)  
  - Uses: `ledger_v1.jsonl` (+ `.meta/.head`), `ledger_cursor.txt`, `ledger_cache.json`, `confirmed_alerts.json`, `shared_reports/`.

## Data flow
1) `ThreatDetector` signs a `ThreatReport` (hash + signature with `config/agent.key`).  
2) `AlertManager` dedupes, stores to `alerts/<id>.json`, and sends to the active connector (`BlockchainConnector` or `FileLedger`).  
3) Sync loop calls `fetch_alerts_since(cursor)`, validates each entry against a `ThreatReport` (looks in `alerts/` and `shared_reports/` via `verify_entry_with_report`), merges into `ledger_cache.json`, and recomputes K-of-N consensus to `confirmed_alerts.json`.  
4) Cursor is persisted in `ledger_cursor.txt` to avoid reprocessing.

## Useful commands
- `cargo test` — validates report signing/verification.
- `cargo run -- blockchain info|show|validate|pending|wipe` — inspect or maintain the chain.
- `cargo run -- verify <id>` — verify hash+signature of a local `ThreatReport`.
- `cargo run -- export` — export local alerts as JSON.

## Important paths
- `alerts/` — local full `ThreatReport` objects.
- `shared_reports/` — exchange folder for reports across nodes (used to validate ledger entries).
- `ledger_cache.json` — validated entry cache (dedupe).
- `confirmed_alerts.json` — K-of-N confirmations on (threat_type, source_ip).
- `blockchain.json` — simple PoW blockchain (if enabled).
- `blocklist.json` — responder output (dry-run by default).
- `audit.log` — JSONL audit (alerts, ledger publishes, confirmations, responder).
- `fuzz/` — cargo-fuzz workspace and targets.

## FileLedger format notes
- NDJSON entries with `ledger_version/hash_alg/encoding/chain_id/payload/prev_entry_hash/entry_hash/entry_sig`.
- Minimal payload: `{entry_id, report_id, report_hash, agent_id, timestamp, threat_type?, source_ip?, agent_pubkey_hash?}`.  
- Hashing/signing uses canonical JSON (sorted keys, compact) before computing hashes or signatures.

## Response
- Runs when new confirmations appear.
- Default dry-run: logs `would block IP` and writes to `blocklist.json`.
- Set `responder.apply = true` (and optional `apply_command`, e.g. `sudo nft add rule ... {ip}`) to actually apply.

## Admin CLI
- `publish <id>`: manually publish a stored alert.
- `sync`: fetch/validate ledger entries once, recompute confirmations, update blocklist.
- `confirmations`: list confirmed alerts (consensus results).
- `blocklist`: list responder block entries.
- `status`: show alert count, cursor, last sync, confirmed count, chain info.

## Fuzz testing (cargo-fuzz)
Targets (under `fuzz/`):
- `threat_report_from_json` — parse arbitrary JSON.
- `threat_report_verify` — parse + verify.
- `network_monitor_process` — feed random events through the monitor.

Run (requires `cargo fuzz` installed and nightly):
```bash
ASAN_OPTIONS=detect_leaks=0 cargo +nightly fuzz run threat_report_from_json -- -max_total_time=60
ASAN_OPTIONS=detect_leaks=0 cargo +nightly fuzz run threat_report_verify   -- -max_total_time=60
ASAN_OPTIONS=detect_leaks=0 cargo +nightly fuzz run network_monitor_process -- -max_total_time=60
```
Corpus/artifacts live under `fuzz/corpus/<target>/` and `fuzz/artifacts/<target>/`. For quick sanity, run `cargo test`.

## Directory overview
- `src/agent/`: network monitor and threat detector (rules/state/signing).
- `src/storage/`: alert manager (dedupe/persist/export).
- `src/ledger/`: ledger types, FileLedger backend, connector trait, validation helpers.
- `src/blockchain/`: simple PoW chain, connector, ledger adapter for the trait.
- `src/responder.rs`: blocklist responder (dry-run/apply).
- `src/audit.rs`: JSONL audit logger.
- `alerts/`, `shared_reports/`: stored reports and shared copies for validation.
- `tests/`: unit tests.
- `fuzz/`: fuzz harnesses and corpora.
