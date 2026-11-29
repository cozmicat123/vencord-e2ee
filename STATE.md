# STATE.md: shared memory. Read first on "start".
Next: Confirm `v1.1.1` CI release & AMO `.xpi` signing succeed, then run live runtime checks (Discord webpack patches, CDN CORS, Vendroid `blob:` Save/Download, and Settings Diagnostics).

## Repos, Remotes & Pins
- Plugin repo: `~/vc-work/e2ee` (branch `dev`, default `main`) = `https://github.com/cozmicat123/vencord-e2ee`
- Upstream Aegires: `~/Aegires` (branch `gen3` @ `e7b2ae2`) = `https://github.com/Curione23/Aegires`
- Upstream Vencord: `~/vc-work/Vencord` = `https://github.com/Vendicated/Vencord` (pinned in `versions.env` @ `ff5810d`)
- VendroidEnhanced: `~/vc-work/vde-plugin` = `https://git.nin0.dev/VendroidEnhanced/plugin` (pinned in `versions.env` @ `3741bd8`), app `~/vc-work/vde-app` (`50c0ae0`)
- Siblings: `~/vc-work/aliucord-e2ee` (`cozmicat123/aliucord-e2ee`), `~/vc-work/valenced-e2ee` (`cozmicat123/valenced-e2ee`)
- CI pins live in `versions.env` (`VENCORD_SHA`, `VDE_PLUGIN_SHA`, `HASH_WASM_VER=4.13.0`, `NOBLE_CIPHERS_VER=2.4.0`). Weekly schedule (Mon 03:00 UTC) + manual `update_deps` tests upstream Vencord/VDE first and only bumps `versions.env` + publishes if `tests/run.mjs`, `pnpm test:ts`, and `pnpm buildWeb` all pass.
- Rolling `builds` URLs: VDE `https://raw.githubusercontent.com/cozmicat123/vencord-e2ee/builds/browser.js` | Clean Userscript `https://raw.githubusercontent.com/cozmicat123/vencord-e2ee/builds/Vencord.user.js`.
- Device: OnePlus 12, Termux (no PC; CI runs full builds + AMO `.xpi` signing on `v*` tags).

## Plugin File Map (`src/userplugins/aegiresE2EE/`)
- `gcm192.ts`: AES-192-GCM via `@noble/ciphers` (Chromium WebCrypto rejects 192-bit keys).
- `fileNames.ts` / `sizeTag.ts`: `<20hex>.enc.<ext>` naming (`FileNames.java` parity) and `[sz:W,H]` media dimension prefix parser.
- `crypto.ts`: v2 message & v3 chunked file crypto (`encrypt`/`decrypt`/`encryptBytes`/`decryptBytes`/`encryptStream`/`decryptStream`), 32B master-key length enforcement, validated `decodeMessageHeaderPreset`, non-blocking AES-192 chunk yields. Zero DOM/Vencord/static-WASM imports.
- `kdfWorker.ts`: single-use Blob Worker for Argon2id WASM (terminates immediately to free 64 MiB heap; verified lazy UMD `exports.argon2id` fallback if CSP blocks workers; `onerror` + `onmessageerror` guarded).
- `fileWorker.ts`: Blob Worker for v3 file encrypt/decrypt (AES-128/256) with single-buffer output, 30s idle auto-terminate, and `crypto_fail` vs `transport_fail` distinction (no double-decrypt).
- `forcedKeys.ts`: built-in channel key derivation (`1562876012675465326` -> `"mojoen"`, mirrors `ForcedKeys.java`).
- `state.ts`: session RAM-only `CryptoKey` state (`userKey`, `userEnabled`, `deriving`), `derivationGen` race guard, toast notifications.
- `media.ts`: streaming encrypted upload hook (`encryptStream` into 4 MiB Blob batches via `CloudUpload.prototype.upload` + `uploadFiles`, guarded strictly by `ENCRYPTED_UPLOAD_MARK`), image+video dimension probing, streaming download decryption (`decryptStream` into 4 MiB Blob batches up to 256 MiB matching Aegires `ENC_VIDEO_MAX`, forced-channel KDF failure sets `"failed"`), mount-safe LRU (100 entries) with forced-channel epoch isolation, `.apng` support.
- `engine.ts`: Flux message/reply ingestion, 12ms batched `MessageCache.commit`, LRU (2000) `WireRecord` map, preserved `replyStoreRef` on restart, fail-closed send/edit encryption preserving `[sz:W,H]`.
- `ui.tsx` / `mediaUi.tsx` / `settings.tsx` / `styles.css`: lock button & modal (touch-safe tooltips via `(hover: none)` + blur/mouseout dismissal), inline media/file tiles (lazy `useWireRecord`, 360px `max-height` on cards/placeholders/media), JIT/WASM/WebCrypto diagnostics, `managedStyle`.
- `index.tsx`: Vencord plugin entry, 3 webpack patches (`ReferencedMessageStore`, `uploadFiles`, `renderAttachments`), `CloudUpload.prototype.upload` hook.

## Verified Protocol & Platform Facts
- KDF: NFKC -> UTF-8 -> Argon2id v1.3 (p=1, t=3, m=65536 KiB, 32B). Salt: `"dcenc2|user-key|v1"` or `"dcenc2|ctx|forced|<chId>"`.
- Presets: 0=AES-128-GCM (16B/12B tag/16B pad), 1=AES-192-GCM (24B/14B/32B), 2=AES-256-GCM (32B/16B/64B, default).
- Wire v2 (msg): `"\u00A7"` + unpadded StdBase64(`[header=(2<<4)|preset, salt(16B), gcmCt+tag]`), ISO 7816-4 pad, HKDF info=`"dcenc2/msg"+preset+u16be(chLen)+ch+u16be(seLen)+se`, AAD=`header+salt+info`.
- Wire v3 (file): `[header=(3<<4)|preset, salt(16B), 64KiB chunks...]`, HKDF info=`"dcenc2/file"+...` -> key+prefix(7B), nonce=`prefix+u32be(counter)+lastFlag(1B)`.
- Aegires `e7b2ae2` added ARM64 NEON JNI for Argon2id/HKDF/SHA-256 (bit-identical to Java), generic encrypted file decrypt, `.apng`, and forward placeholder UI; wire protocol unchanged.
- Dual CI build invariant: clean Vencord built BEFORE VDE plugins/blacklist (`vendroid-browser.*`). `managedStyle` required because VDE hardcodes `browser.css`.

## Milestones
- M1-M4 & v1.0.0: Core crypto, 2-way Java<->TS vectors, full Vencord plugin, encrypted media/files, AMO-signed `.xpi` — DONE.
- v1.1.0: Full zero-truncation audit + hardening (touch-safe tooltips, streaming `decryptStream` 4 MiB Blob batching / 256 MiB cap, 30s-idle `fileWorker`, forced-channel epoch isolation in media & engine, mount-safe LRU, video `[sz:W,H]` + empty-caption edit preservation, `.apng`, `replyStoreRef` restart fix, 32B key guard, Vencord `ff5810d` + auto-updating `versions.env` CI), merged `dev` -> `main` and tagged `v1.1.0` — DONE.
- v1.1.1: Streaming `encryptStream` uploads + blind zero-truncation re-audit fixes (forced-channel KDF failure `"failed"` state avoiding auto-decrypt loop, `ENCRYPTED_UPLOAD_MARK`-only upload skip for `*.enc` local files, 360px `max-height` on `.vc-aegires-media-card`, verified `kdfWorker.ts` UMD fallback), merged `dev` -> `main` and tagged `v1.1.1` — DONE.
