# Marketplace

## Reproduce the checks

Use Node 22.18 or newer for the registry. To build the verifier, check out the exact commit in `verifier.json` in a separate directory. The upstream service build requires Node 26.13.0. In that checkout run `npm ci --prefix tools/services --ignore-scripts --no-audit --no-fund` and `cargo build --locked -p reeflat-core --bin verifier`. Set `REEFLAT_SOURCE` and `REEFLAT_VERIFIER` to the absolute checkout and executable paths. Run `npm test` here with a disposable system temporary directory. The tests use Python 3's standard library to generate compressed and malformed archive fixtures. They create disposable test keys and run loopback HTTP servers. The registry has no package dependencies.

When building only the verifier from a fresh checkout, the service bundler still follows the UI TypeScript configuration. Use the headless build step in `.github/actions/verifier/action.yml` if the generated NSH configuration is absent.

## Admission and updates

Public admission accepts a ZIP up to 64 MiB (67,108,864 bytes), including its headers. Larger uploads fail with `market_package_quota`. Request manual review in a marketplace issue with the release URL and size. A review request does not bypass the quota. Keep the executable JavaScript entry within 1 MiB or expect `entry_script_too_large`. Declare static resources separately for on-demand reads.

Stream each download into a private file (0600). Check both the advertised size and the running byte count, then compare SHA-256 with the release digest when provided. Run `verifier --market [--previous old.zip] package.zip`. Match the pinned version, feature list and package digest. Only Rust interprets the archive directory. For each display asset, read the verified `position` range, decode method 0 or 8, and check the size, CRC and SHA-256. Only display metadata goes into the signed snapshot.

Sign ZIP uploads with the measured digest and send the exact content length. Stream the previous release to disk and verify it before comparing upgrades. Hash readbacks and offline mirror objects as streams. Remove staging files on success or failure. GitHub JSON and key documents are limited to 4 MiB, snapshots to 16 MiB, and individual display assets to 768 KiB or their stricter format limit.

Run `node src/main.mjs discover proposals` with an unused output directory. An optional second argument restricts the creation date range, for example `2026-01-01..2026-01-31`. Split incomplete searches into smaller windows. Submit one generated file under `registry/extensions/` per PR. Proposal files use UTF-8, two spaces and one final LF. The registry review uses the base checkout and a separate checkout of the proposed merge with its base history. No package code runs.

Only an owner-authored PR from the same repository can change an existing binding through the review job. Keep the original creation time, kind and repository ID. Increment the update time. For a transfer, review the new owner and a compatible higher release together. For withdrawal, retain the original binding and release, set status to `revoked` and include `revocation` with `reason`, `revokedAt` and optional `revokedDigests`. A revoked binding is permanent.

Discovery only proposes. Publication uses the merged registry on protected main. Polling resolves the repository ID again and selects the highest stable version. Upgrades pass the previous verified ZIP to the pinned verifier. A transient failure yields `stale`. A missing source yields `unavailable`. A transfer or rejected package yields `quarantined`. These keep the last valid package and its original proof fields. A new binding without a valid package has no proof. Valid sources recover to `healthy`. Explicit quarantine stops polling. A signed revocation overrides cached releases.

## Trust and wire format

Generate two independent key pairs on isolated systems. Use `node src/offline.mjs generate DIRECTORY` with a new private directory outside the checkout for each. Keep the root private key offline. Distribute its raw Base64 public key independently to clients. The repository copy goes in `trust/root.txt`. Only the operator PKCS#8 PEM and its ID belong in the publishing environment.

Create a policy document with format 1, positive integer generation, keys and revokedKeyIds. Each key has keyId, purpose `market-index-release`, publicKey, notBefore and notAfter. Use unique key IDs and material. On the offline system run `node src/offline.mjs delegate ROOT_DIRECTORY POLICY_FILE OUTPUT_FILE`. Review the signed public output before installing it as `trust/keys.json`. Increase the generation for every change and carry revocations forward.

All signed documents use UTF-8 without BOM or trailing newline. Sort object names recursively by UTF-16 code units. Use JSON.stringify string escaping, exact safe integers and no extra whitespace. Preserve array order. Reject noncanonical input. IDs for owners and repositories are positive decimal strings. Use UTC timestamps with three fractional digits and Z. Digests are lowercase hex SHA-256 of raw bytes. Ed25519 signatures use standard padded Base64 of exactly 64 bytes.

Sign the ASCII prefix below, then one LF byte and the canonical document excluding only its top-level signature. All documents have format 1.

| Document | Prefix | Signed fields |
| --- | --- | --- |
| keys.json | reeflat-market-root | format, generation, keys, revokedKeyIds |
| head.json | reeflat-market-head | format, sequence, keysGeneration, keysPath, keysSha256, snapshotPath, snapshotSha256, publishedAt, expiresAt, keyId |
| proof | reeflat-market-release | format, key, version, sha256, ownerId, repoId, keyId |

The proof has exactly eight fields including signature. The signed head pins the key document and the snapshot by digest. The snapshot includes format, sequence, entries and revocations. Each entry binds key, kind, repository, ownerId, repoId and health. A release adds release, metadata, display and proof. The release binds version, releaseId, assetId and sha256. Address ZIPs as `objects/<sha256>.zip`, snapshots as `snapshots/<sha256>.json` and display assets as `assets/<sha256><extension>`. Previous key documents use `keysets/<sha256>.json`.

Run `node src/offline.mjs verify MIRROR ROOT_PUBLIC_FILE [FLOOR_FILE]` against a local mirror. Persist the returned floor object only after a complete successful check. Reject lower sequence or key generation, changes at the same counter, revoked keys and expired heads. Head validity is at most seven days. If keys and head disagree during rotation, retry later. Only the publisher may use a digest-bound previous delegation to recover an interrupted rotation.

## Operations

Protect main, require owner review for infrastructure or trust changes, restrict the marketplace-publish environment to protected main and keep the publisher the sole bucket writer. Enable Actions PR creation. If a bot PR has no review run, have a maintainer trigger review by reopening it before merge. The discovery job warns after 45 days without a main commit. Monitor scheduled jobs independently and re-enable them after inactivity. Manual runs can refresh the signed head.

Set the five environment secrets listed in the publish workflow. Scope storage access to the dedicated bucket. Use the initialization input only after confirming an empty bucket. A normal run refuses a missing head. The publisher reads back immutable objects, verifies the staged chain and switches the head with a strong ETag condition. A failed condition aborts the run. Never run another writer alongside cleanup. Each conditional delete rechecks the active head and excludes all live paths. Cleanup only handles known content-addressed names. A failed run can leave unreferenced objects until the next successful publication.

The preview input maps to `--prune-dry-run`. It publishes the new head and lists deletion candidates without deleting them. An ordinary run keeps one release per extension. Readers encountering a missing old object should fetch and verify a fresh head before retrying.

## 运行边界

首次发布前请独立核对根公钥。离线保存根私钥。只向发布环境提供运营私钥。启用分支保护和唯一写入者。首次初始化前确认专桶为空。清理预览也会切换签名头。普通发布只保留每个拓展的最新版。换钥中断时停止消费，待重新发布后核验。撤销优先于本地缓存。
