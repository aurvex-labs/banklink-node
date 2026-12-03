# Changelog

## 0.7.0 — 2026-12-03

- **Post-quantum by default.** `postQuantum` is now on unless set to `false`. `keys.init`, `keys.rotate` and one-off jobs use suite-2 keys (X-Wing + Ed25519/ML-DSA-65), and every job refuses a worker whose per-job key is classical. Production workers have issued post-quantum per-job keys since 2026-12-03.
- Existing classical keys keep working unchanged. Run `keys.upgradeToPostQuantum()` once to protect saved profiles; it keeps the same seed. Upgrade every process that uses the key to 0.6.0 or later first, because 0.5.x and earlier can't use a suite-2 key.
- A seed registered by 0.7.0 gets its suite-2 kid, not the suite-1 kid 0.6.0 would register. Clients from 0.6.0 on recognise both.
- `postQuantum: false` restores the 0.6 behaviour, for an API or worker that predates suite 2.

## 0.6.0 — 2026-12-03

- Post-quantum v2 (crypto 0.3.0, suite 2): X-Wing (ML-KEM-768 + X25519) encryption and Ed25519 + ML-DSA-65 signatures, following the December 2026 NSA/CISA guidance and industry statement on NIST post-quantum cryptography.
- `postQuantum: true` registers and rotates to post-quantum keys, uses post-quantum one-off keys, and refuses any worker whose per-job key is classical.
- `keys.upgradeToPostQuantum()` moves the organisation's key and every saved profile to the post-quantum key derived from the **same seed**. It needs no new backup and no bank login, and is safe to repeat.
- The client recognises a seed's registered key in either suite, so mixed fleets keep working during an upgrade.
- Every request sends `Banklink-PQ: 1`, so the API asks workers for post-quantum per-job keys even for classical customer keys. Older APIs ignore the header.
- Recommend Node 24+, which also negotiates post-quantum TLS (X25519MLKEM768) with the API.

## 0.5.1 — 2026-12-01

- Update the README: v2 is available to every organisation with a live API key that has the `v2` scope. No code changes.

## 0.5.0 — 2026-11-27

- Add customer-key hosted link and access requests with creation, status, revocation and one-time sealed-result collection.
- Add local private-seed generation and signed public-key export for named dashboard customer keys.
- Bind saved hosted links to a selected customer key and expose hosted request types.
- Keep completed results collectible with their original key after rotation and reject mismatched keys before collection.
- Preserve safe customer-key error codes in the v2 client.

## 0.4.0 — 2026-11-19

- Capitec QR progress for v1 link and manual sync, with an explicit retry within
  15 seconds. The old Capitec OTP method and session token are removed.
- v2 QR scan statuses and a retry action on `qr_expired`, so Capitec works in v2.
- Add `OnlineBankingDisabledError` (`online_banking_disabled`), a subclass of
  `BankLoginFailedError`, for Capitec profiles with Online Banking switched off.

## 0.3.0 — 2026-11-13

- Add `BanklinkV2` for customer-held keys, encrypted profiles, sealed jobs and local result decryption. V2 requires an enabled organisation and an explicitly scoped live API key.
- One-off `profiles.syncOnce` uses a throwaway key and needs no saved customer seed.
- Add `onStatus` progress events, including bank-app approval deadlines and resends.
- Bundle crypto 0.2.1 with two pinned production worker roots; verify signed worker lists and tickets before releasing credentials.
- Add `FileVersionCache` via `@banklink/sdk/local`. The default export retains v1 compatibility and the 0.2.0 webhook helpers.
- CLI and MCP remain on hold: no executable, MCP export, or CLI/MCP build files are published.

## 0.2.0 — 2026-10-01

### Added
- `constructWebhookEvent()` and `verifyWebhookSignature()` to verify the
  `Banklink-Signature` header on webhook deliveries, with replay protection and
  support for both secrets during a rotation. `WebhookSignatureError` is thrown
  when verification fails.
- `redirectUrl` on `requests.createLink()` and `requests.createAccess()`.
- `OrgNotVerifiedError` (HTTP 403, `org_not_verified`), thrown when creating a
  live link or access request before your link profile is verified.
- `HostedRequest` now types `kind`, `name`, `redirect_url`, `completed_at`,
  `last_error` and `delivery_error`. New `WebhookEvent`, `WebhookEventType` and
  `RedirectStatus` types.

### Fixed
- API errors are parsed from the `{ error: { code, message } }` envelope. Error
  messages previously read `[object Object]` and every error's `code` was
  `api_error`; they now carry the API's message and code.

### Changed
- Live webhook URLs for link and access requests must be https on your verified
  domain (enforced by the API).

## 0.1.0

- Initial release: accounts, transactions, balances, bank linking, hosted link
  and access requests.
