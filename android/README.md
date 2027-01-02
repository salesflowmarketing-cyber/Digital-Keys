# Digital Keys — Android

The Android client for Digital Keys: a credential vault that agents can **use without ever seeing**.

Status: **builds in CI** (`.github/workflows/android.yml`, artifact `digital-keys-debug-apk`),
unit tests green, installed and exercised on a Galaxy S25. Written against `docs/ANDROID_PLAN.md`.

## What this is

A thin Android front-end over the existing Python broker. It does **not** reimplement the crypto:

- **`vault.json` format and the broker are unchanged** — the same Python code that runs on Fedora.
- This app adds the two things Android uniquely requires: a **biometric gate** (the vault key is wrapped
  by a key living in the Android Keystore / StrongBox) and an **Autofill service** (system-wide fill).
- An AI agent still never sees a secret. It asks; the human approves with a fingerprint; the broker
  injects at the last hop; the token dies after one use.

## Security posture

| Control | Mechanism |
|---|---|
| Vault key wrapping | AES-256 key generated **inside the Android Keystore** (StrongBox where available), `BIOMETRIC_STRONG`, auth on every use |
| Key invalidation | Enrolling a new biometric destroys the wrapping key |
| Cloud backup | `android:allowBackup="false"` **plus** `data_extraction_rules.xml` (cloud + device transfer both excluded) |
| Network | `INTERNET` is declared — Android requires it to open *any* socket, loopback included. The app connects to nothing but the configured broker URL. Cleartext is allowed because the broker is a local service |
| Permissions held | **None.** No storage, no overlay, no notifications |
| Autofill | Labels only in `FillResponse`; plaintext exists only after per-use biometric approval, for the approved fields, once |
| Origin allowlist | Per-record `allowed_origins` enforced server-side by `/v1/reveal` |

## Broker placement — read this before building

The broker **must not run in the agent's sandbox**. If the vault lives somewhere the agent can read,
the guarantee is void.

Runnable placements, in order of preference:

1. **Bundled with this app** (planned) — the broker process runs under the app's own private storage.
   The agent sandbox cannot read it (verified: the sandbox cannot see `/data/data` at all).
2. **Termux** on the same device — separate app, separate UID. Reachable over loopback.
3. **Laptop on the LAN/Tailscale** — use `--allow-private`; still the same Python broker.

All three speak the same protocol. This app always talks HTTP to `BrokerBridge`'s base URL regardless.

### Credential channels (do not conflate)

| Channel | Proves | Used by |
|---|---|---|
| Capability token | "human approved *this one call*" | Agent → broker (`/v1/request`) |
| Control token (bearer) | "this is the operator's process" | This app → control routes |
| Vault passphrase | "the vault should open now" | Second factor on grant/reveal |

The passphrase is **never stored in plaintext** and never read from the environment by this app.
At setup it is wrapped by the Keystore key; at reveal time it is unwrapped *only* inside a
biometric-authenticated callback and dropped immediately.

## Layout

```
app/src/main/java/app/digitalkeys/
  DigitalKeysApp.kt            application shell (no unlocked state, ever)
  MainActivity.kt              setup: broker URL, control token, passphrase wrap, emergency stop
  biometric/
    KeystoreVaultKey.kt        StrongBox/TEE key, wrap/unwrap, CryptoObject binding
  broker/
    BrokerBridge.kt            HTTP client for the Python broker (agent + control routes)
    BrokerConfigStore.kt       EncryptedSharedPreferences: URL, control token, wrapped passphrase
  autofill/
    VaultAutofillService.kt    onFillRequest (labels only) / onSaveRequest (refused)
    ApproveActivity.kt         per-use biometric gate -> authenticated Dataset
app/src/main/res/xml/
  autofill_service.xml         provider descriptor
  data_extraction_rules.xml    backup exclusions
app/src/main/AndroidManifest.xml
```

## Building

Requires JDK 17+ and the Android SDK (API 35). On a Fedora host:

```bash
sudo dnf install java-21-openjdk @development-tools   # or your preferred JDK
# Android SDK: https://developer.android.com/studio#command-line-tools-only
export ANDROID_HOME=$HOME/Android/Sdk
cp local.properties.example local.properties   # set sdk.dir=/path/to/sdk
./gradlew :app:assembleDebug
```

`local.properties` is git-ignored and must never be committed (it contains an absolute path only,
but there is no reason to share it).

**Not yet done:** `assembleDebug` has not been run against a real SDK in this environment.
Treat the first build as the verification step, not a formality.

## Relationship to the Python implementation

- Vault format: **identical**. A vault written by Fedora `dk` must be readable here and vice versa.
  Cross-language vectors are the first test to write (see `app/src/test/`).
- Broker protocol: **identical**. This app is a client, including for the new `/v1/reveal` route.
- Crypto: **not reimplemented**. Argon2id + AES-256-GCM stay in Python; the Keystore key only *wraps*
  the derived master key.

## Explicitly not doing

- No cloud sync of a decrypted vault. Ever.
- No long-lived unlock session. Every fill re-authenticates.
- No background service holding an unlocked vault between fills.
- No connection to anything except the configured broker URL. (INTERNET itself is unavoidable: without it even 127.0.0.1 sockets fail with EACCES.)
- No saving credentials from autofill prompts (`onSaveRequest` refuses).
- No bulk export route in the broker. `/v1/reveal` returns exactly one secret, for one approved origin.
