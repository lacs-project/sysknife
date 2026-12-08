//! Forward Ed25519-signed hash chain for the audit log.
//!
//! Each `transactions` row stores `chain_hash` and `prev_chain_hash` columns.
//! On insert, the daemon computes
//!
//! ```text
//! chain_hash = ed25519_sign(ROW_DOMAIN || canonical(immutable_fields) || prev_chain_hash, signing_key)
//! ```
//!
//! The `ROW_DOMAIN` prefix is **part of the signed message**, not decoration:
//! it is what stops a row signature from ever verifying as a checkpoint or
//! approval-receipt signature. An independent verifier that omits it will
//! never reproduce a valid `chain_hash`.
//!
//! and stores both (the signature is hex-encoded; the first row in a chain has
//! `prev_chain_hash = ""`). Ed25519 signatures are deterministic (RFC 8032), so
//! the same content always produces the same `chain_hash`.
//!
//! Verification (`sysknife audit verify`) walks rows in `seq` order and checks
//! each row's signature **with the public key**, reporting the first broken
//! link. A row this build cannot check (a `chain_version` it does not know, or
//! a `key_id` it does not hold whose signature the loaded key does not
//! reproduce) is recorded and walked past, with its `prev_chain_hash` link
//! still checked. The walk returns `Broken` if any later row is provably
//! broken, and `CannotVerify` only when nothing is. Through 0.26.1 the walk
//! stopped at such a row, so editing one `chain_version` or `key_id` column
//! hid every forged or deleted row after it behind exit 2.
//!
//! Because verification needs only the public key, an auditor or a
//! central log aggregator can verify the chain **without holding the private
//! key** — they cannot forge entries. This is the property a symmetric MAC
//! (the previous HMAC-SHA256 design) could not provide: with an HMAC, the
//! verifier and the forger are the same principal.
//!
//! ## Threat model
//!
//! - **Non-repudiation (asymmetric).** The daemon signs with the private key;
//!   anyone with the exported public key (`<key>.pub`) can verify but not
//!   forge. A compromise of the verifier does not enable forgery.
//! - **Compromised host / root.** An attacker who reads the private key file
//!   can forge *future* entries. Mitigation is to anchor signed checkpoints to
//!   an append-only external sink (see `checkpoint_sink`) so that later
//!   tampering with past entries becomes *detectable* and the tamper window is
//!   bounded to "after compromise".
//! - **Tail truncation** is undetectable by the chain walk alone: an attacker
//!   who deletes the last K rows leaves a still-consistent chain. It is caught
//!   by anchoring signed checkpoints to an independent append-only sink, since
//!   a truncated chain can no longer reproduce a previously anchored
//!   `(seq, chain_tip)` (see `verify_checkpoints` and `checkpoint_sink`). The
//!   best-effort `audit_watermark` journald forward is a lighter complement.
//! - **In-flight modification** between insert and read is mitigated by
//!   computing the signature *before* INSERT and writing it in the same SQL
//!   statement.
//! - **Status mutations are not in the chain.** The mutable `status` field
//!   is intentionally excluded — the chain protects the *authorisation
//!   decision* (immutable fields captured at insert time), not the live
//!   execution state. Status transitions are chained separately, in the
//!   append-only `audit_events` table (created by migration v2 in
//!   `transactions.rs`), and `verify_event_chain` / `verify_event_binding`
//!   below verify that table.
//!
//!   Until 0.19.0 this paragraph said the same thing while
//!   `TransactionStore::update_status` called `append_event` zero times, so
//!   `audit_events` held the approval lifecycle and nothing else. No event
//!   recorded `Running -> Succeeded`, `Failed`, `RolledBack` or `NeedsReboot`.
//!   An action that ran to completion could be rewritten in the `status`
//!   column as `Canceled`, `sysknife history` reported it canceled, and
//!   `sysknife audit verify` still reported the chain `Intact`, because
//!   nothing in the chain had an opinion about the outcome. An investigator
//!   reading this paragraph would have believed the outcome was protected.
//!
//!   `update_status` now appends a `status_*` event in the same sqlite
//!   transaction as the column write, so the two cannot diverge through a
//!   crash, and `TransactionStore::status_matches_chain` compares each row's
//!   `status` against the newest status event chained for it. Rewriting the
//!   column no longer agrees with a signed record.
//!
//!   That fix reached SQLite only. Through 0.26.1 the Postgres backend, the
//!   one meant for centralised deployments, appended no status event on any
//!   path and its verify functions left the status verdict unset, so the
//!   original gap stayed open there. Postgres now appends the same events in
//!   the same sqlx transactions and runs the same comparison
//!   (`status_outcome`). Its rows written before migration 5 carry no status
//!   event, so a terminal status on one of them is reported as unproven rather
//!   than as a rewrite. The marker that says so (`predates_status_events`) is
//!   an unsigned column: flipping it can turn a detected rewrite on an older
//!   row into "cannot verify" (exit 2), never into a pass.
//!
//!   Exploiting the original gap needed write access to a database that is
//!   `0600` inside a `0700` directory owned by the daemon account, so on
//!   SQLite the attacker was already root or the `sysknife` user. On Postgres
//!   it needs `UPDATE` on `transactions`, held by the daemon's role and by any
//!   other role the deployment grants it. Either way the cost was to the
//!   investigator afterwards, not to the boundary.
//!
//! ## Key management
//!
//! The Ed25519 private key (a 32-byte seed) lives in a file. By default the
//! path is `<db_dir>/audit-key` (sibling of the SQLite database, or of
//! whatever directory `sysknife_core::default_database_path` resolves to in
//! production), and the env var `SYSKNIFE_AUDIT_KEY_PATH` overrides it for
//! systemd unit drop-ins (typically `/etc/sysknife/audit-key`). The file is
//! created with mode `0o600` on first daemon start if it does not exist;
//! subsequent runs refuse to start if it is world-readable. The public key is
//! written alongside as `<key>.pub` (hex) for auditors and aggregators.
//!
//! Future epochs (key rotation): each row already carries a `key_id`
//! column. A planned rotation flow appends a checkpoint row signed with the
//! outgoing key whose payload references both public-key fingerprints;
//! verification walks the chain through epoch boundaries by looking up each
//! row's `key_id` in a directory of retired public keys. For now, all rows use
//! `key_id = "v1"` and rotation is manual (delete the chain, regenerate). With
//! one epoch, a row whose `key_id` differs is still tried against the loaded
//! key before it is conceded as unverifiable: `key_id` is inside the signed
//! message, so a signature the loaded key reproduces is authentic.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use sysknife_types::RiskLevel;
use zeroize::{Zeroize, Zeroizing};

/// Stable identifier for the current key generation. Stored in every row.
/// Tied to the schema, not the key bytes — rotation will introduce `"v2"` etc.
pub const CURRENT_KEY_ID: &str = "v1";

/// Hex-encoded length of an Ed25519 signature (64 raw bytes → 128 hex chars).
pub const HASH_HEX_LEN: usize = 128;

/// Domain-separation tags for Ed25519 signing contexts. They MUST stay distinct
/// and prefix-free so a signature made in one context can never verify in any
/// other. Enforced by the `domain_tags_are_distinct_and_prefix_free` test.
const ROW_DOMAIN: &[u8] = b"sysknife-audit-row-v1\x1f";
const CHECKPOINT_DOMAIN: &[u8] = b"sysknife-checkpoint-v1\x1f";
const APPROVAL_DOMAIN: &[u8] = b"sysknife-approval-receipt-v1\x1f";
const EVENT_DOMAIN: &[u8] = b"sysknife-audit-event-v1\x1f";
/// HKDF info string for deriving the `request_hash` HMAC key from the audit
/// key material. Not an Ed25519 signing context — the derived key never signs
/// — but it follows the same prefix-free discipline so no two derivations can
/// alias. Enforced by the same `domain_tags_are_distinct_and_prefix_free` test.
const REQUEST_HASH_DOMAIN: &[u8] = b"sysknife-request-hash-v1\x1f";

/// Row encoding written before the caller-identity migration: no
/// `caller_role`, no `event_tip`. Still verifiable — see [`ChainIdentity`].
pub const CHAIN_VERSION_LEGACY: u32 = 1;
/// Row encoding that added `caller_role` and `event_tip`.
///
/// This is a **stable literal, never an alias for the newest version**. The v2
/// encoder signs this value, and `ChainRow::identity` dispatches stored rows
/// against it. Point either at `CHAIN_VERSION_CURRENT` and the next encoding
/// bump silently re-encodes every v2 row on disk, breaking audit logs while the
/// unit suite stays green, because in-memory tests sign and verify under the
/// same constant. `a_row_written_by_the_previous_release_still_verifies` is the
/// golden vector that notices.
pub const CHAIN_VERSION_V2: u32 = 2;
/// Row encoding that added `caller_principal` on top of v2, so a row names the
/// account that asked, not only its role class.
///
/// A stable literal for the same reason [`CHAIN_VERSION_V2`] is one: the v3
/// encoder signs this value and `ChainRow::identity` dispatches stored v3 rows
/// against it, so it must not move when a v4 encoding arrives.
/// `a_v3_row_on_disk_still_verifies` is the golden vector that notices if it does.
pub const CHAIN_VERSION_V3: u32 = 3;
/// Row encoding that changed what `request_hash` *is*, without changing which
/// fields are signed.
///
/// Up to v3 the column held a bare `SHA-256(action_name || 0x00 ||
/// canonical_json(params))` over the **unredacted** parameters (#268). An
/// export (`sysknife audit export`) serialises that column, so it carried an
/// offline-crackable commitment across the `0600`-in-`0700` boundary the
/// database is kept inside. For a low-entropy, partly-public parameter set —
/// `ConfigureWifi`, where the SSID broadcasts and only the passphrase is
/// unknown — a single unsalted SHA-256 is the cheapest thing a GPU cracks.
///
/// v4 keeps the same field set as v3 but commits to `request_hash` computed as
/// an HMAC-SHA256 keyed by the audit key (see [`RequestHashKey`]). The binding
/// an offline verifier needs is unchanged, because `verify_rows` treats the
/// stored column as opaque and re-signs it rather than recomputing it; what is
/// removed is the ability for a holder of an export to re-derive or brute-force
/// the preimage without the key.
///
/// A stable literal for the same reason [`CHAIN_VERSION_V2`] and
/// [`CHAIN_VERSION_V3`] are: the v4 encoder signs this value and
/// `ChainRow::identity` dispatches stored v4 rows against it, so it must not
/// move when a v5 encoding arrives. `a_v4_row_on_disk_still_verifies` is the
/// golden vector that notices if it does.
pub const CHAIN_VERSION_V4: u32 = 4;
/// The encoding this binary *writes*. Always an alias for the newest versioned
/// constant, never used to encode or dispatch a specific generation.
///
/// Kept distinct from the per-version literals because those two jobs pull in
/// opposite directions: the writer must move with each new encoding, while every
/// stored generation must keep being reproduced byte for byte forever.
pub const CHAIN_VERSION_CURRENT: u32 = CHAIN_VERSION_V4;

/// Event-row encoding written before the approver-identity migration: the
/// six-field message with no account among them. Still verifiable — see
/// [`EventIdentity`].
pub const EVENT_VERSION_LEGACY: u32 = 1;
/// Event-row encoding that appends `caller_principal`, so a verified approval
/// event names the account that granted, consumed or revoked the receipt
/// instead of leaving the investigator to infer it from the daemon's
/// authorization rules (#249).
///
/// A stable literal for the same reason [`CHAIN_VERSION_V2`] is one: the
/// encoder signs this value and `EventRow::identity` dispatches stored rows
/// against it, so it must not move when a future encoding arrives.
pub const EVENT_VERSION_V2: u32 = 2;
/// The event encoding this binary *writes* for approval events. Always an
/// alias for the newest versioned constant, never used to dispatch a specific
/// generation.
pub const EVENT_VERSION_CURRENT: u32 = EVENT_VERSION_V2;

/// Loaded Ed25519 signing key + its identifier. Construct via
/// [`AuditKey::load_or_generate`].
///
/// `Clone` is intentional: the audit-verify CLI needs to load the key once
/// and share it between the SQLite read-only path and the Postgres pool.
///
/// `Debug` is implemented manually to redact the signing key. A derived
/// `Debug` would dump the private key via any `tracing::debug!("{key:?}")`
/// or `dbg!(key)` site, which would leak the audit secret into journald.
/// We keep `key_id` visible because operators need to identify which key
/// generation a record belongs to when triaging chain breaks.
#[derive(Clone)]
pub struct AuditKey {
    key_id: String,
    signing: SigningKey,
}

impl std::fmt::Debug for AuditKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render the private key. A derived `Debug` (or printing the
        // signing key) would leak the audit secret into journald via any
        // `tracing::debug!("{key:?}")`. `key_id` is not secret and is kept
        // visible for triaging chain breaks.
        f.debug_struct("AuditKey")
            .field("key_id", &self.key_id)
            .field("signing", &format_args!("<redacted signing key>"))
            .finish()
    }
}

// The `SigningKey` zeroizes its secret scalar on drop (ed25519-dalek `zeroize`
// feature), so no manual `Drop` is needed to keep the private key out of
// post-free memory.

#[derive(Debug, thiserror::Error)]
pub enum AuditKeyError {
    #[error("io error reading audit key {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "audit key file {path} has unsafe permissions {mode:#o}; \
         tighten with `chmod 600 {path:?}` and restart"
    )]
    UnsafePermissions { path: PathBuf, mode: u32 },
    #[error(
        "audit key file {path} is too short ({len} bytes); \
         expected at least 32 bytes of random material"
    )]
    KeyTooShort { path: PathBuf, len: usize },
}

impl AuditKey {
    /// Load the audit key from `path`. If the file does not exist, generate a
    /// 32-byte cryptographically random key and write it with mode `0o600`.
    ///
    /// On every load (including freshly generated), the file's permissions
    /// are checked: any bit beyond `0o600` for owner-only access is rejected
    /// — a world-readable audit key is a self-defeating audit chain.
    pub fn load_or_generate(path: &Path) -> Result<Self, AuditKeyError> {
        if !path.exists() {
            generate_key_at(path)?;
        }

        let metadata = std::fs::metadata(path).map_err(|e| AuditKeyError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;

        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            // Group or world bits set — reject.
            return Err(AuditKeyError::UnsafePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }

        let mut key_bytes = std::fs::read(path).map_err(|e| AuditKeyError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        if key_bytes.len() < 32 {
            return Err(AuditKeyError::KeyTooShort {
                path: path.to_path_buf(),
                len: key_bytes.len(),
            });
        }

        let mut seed = [0u8; 32];
        seed.copy_from_slice(&key_bytes[..32]);
        let signing = SigningKey::from_bytes(&seed);
        seed.zeroize();
        key_bytes.zeroize();

        Ok(Self {
            key_id: CURRENT_KEY_ID.to_string(),
            signing,
        })
    }

    /// Construct a key from a 32-byte seed. For tests only — production builds
    /// always go through [`Self::load_or_generate`] for the permission check.
    #[cfg(test)]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes[..32]);
        let signing = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Self {
            key_id: CURRENT_KEY_ID.to_string(),
            signing,
        }
    }

    /// Stable identifier for this key generation.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Derive the [`RequestHashKey`] that keys `request_hash` (#268).
    ///
    /// HKDF-SHA256 over the signing seed with the request-hash domain tag as
    /// info and no salt: the derived key is cryptographically separate from
    /// the Ed25519 scalar, so holding one says nothing about the other, and
    /// the domain tag keeps this derivation from aliasing any other use of
    /// the same key material.
    pub fn request_hash_key(&self) -> RequestHashKey {
        RequestHashKey::derive_from(self.signing.as_bytes())
    }

    /// Compute the chain signature for `content` linked to `prev_chain_hash`.
    ///
    /// Hex-encoded Ed25519 signature over `canonical(content) || prev_chain_hash`.
    /// Deterministic (RFC 8032): identical inputs always yield the same value.
    pub fn chain_hash(&self, content: &ChainContent, prev_chain_hash: &str) -> String {
        let sig = self.signing.sign(&chain_message(content, prev_chain_hash));
        hex::encode(sig.to_bytes())
    }

    /// The public verifying key for this audit key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    /// Hex-encoded 32-byte Ed25519 public key. Safe to publish; auditors use it
    /// to verify the chain without the ability to forge entries.
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    /// SHA-256 fingerprint of the 32 raw public key bytes, lowercase hex (#619).
    ///
    /// Safe to publish: it names the key without disclosing it, and unlike the
    /// constant `CURRENT_KEY_ID` it distinguishes one host from another. This is
    /// what `sysknife doctor` prints and what `SYSKNIFE_DAEMON_KEY` pins.
    ///
    /// Bare SHA-256 of the raw bytes, with no domain separator: the fingerprint is
    /// a name for the key, and a client recomputing it from `<key>.pub` must get
    /// the same answer without knowing anything about this crate.
    pub fn fingerprint_hex(&self) -> String {
        fingerprint_of_verifying_key_hex(&self.verifying_key_hex())
            .expect("a key we hold always has a valid public half")
    }

    /// Derive the bearer receipt for one immutable preview. The signature is
    /// deterministic, so a failed response delivery can be retried without
    /// storing plaintext bearer credentials in the database.
    pub fn approval_receipt(&self, transaction_id: &str, request_hash: &str) -> String {
        // Frame both fields through `push_field` (the same escaping used for
        // chain rows) so the signed message is injective in
        // (transaction_id, request_hash). Raw concatenation with a bare 0x1F
        // would alias distinct inputs if either field ever contained 0x1F;
        // escaping removes that dependency on the callers' value shapes.
        let mut message = APPROVAL_DOMAIN.to_vec();
        push_field(&mut message, "txid", transaction_id);
        push_field(&mut message, "reqhash", request_hash);
        hex::encode(self.signing.sign(&message).to_bytes())
    }

    /// Chain-stored SHA-256 commitment to the deterministic approval receipt.
    pub fn approval_commitment(&self, transaction_id: &str, request_hash: &str) -> String {
        approval_receipt_digest(&self.approval_receipt(transaction_id, request_hash))
    }
}

pub fn approval_receipt_digest(receipt: &str) -> String {
    hex::encode(Sha256::digest(receipt.as_bytes()))
}

/// Message signed for a row: `ROW_DOMAIN || canonical(content) || prev_chain_hash`.
///
/// The leading domain tag separates row signatures from checkpoint signatures
/// so a signature produced in one context can never verify in the other, even
/// if the framed fields were ever to overlap.
fn chain_message(content: &ChainContent, prev_chain_hash: &str) -> Vec<u8> {
    let mut msg = ROW_DOMAIN.to_vec();
    msg.extend_from_slice(&content.canonical_bytes());
    msg.extend_from_slice(prev_chain_hash.as_bytes());
    msg
}

/// Resolve the audit key file path: `$SYSKNIFE_AUDIT_KEY_PATH` if set,
/// otherwise `<db_dir>/audit-key` (sibling of the database). This is the single
/// definition of the key-location precedence documented in the module header;
/// the CLI verify/checkpoint paths resolve through it so they always agree with
/// the daemon on where the key lives.
pub fn resolve_audit_key_path(db_path: &Path) -> PathBuf {
    std::env::var("SYSKNIFE_AUDIT_KEY_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            db_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("audit-key")
        })
}

/// HMAC-SHA256 key for the `request_hash` column (#268).
///
/// Derived from the audit key material through [`AuditKey::request_hash_key`];
/// never constructed from the raw signing seed by any other path. The keying
/// is what makes an exported `request_hash` uncrackable: before v4 the column
/// was one unsalted SHA-256 over the unredacted parameters, so an export let
/// any holder brute-force low-entropy values such as a Wi-Fi passphrase
/// offline. An HMAC keeps the preview/execute binding the daemon needs — and
/// the opacity the offline verifier needs, since `verify_rows` re-signs the
/// stored column rather than recomputing it — while removing the ability to
/// test guesses without the key.
///
/// `Debug` is manual and never renders the key bytes, for the same reason
/// [`AuditKey`]'s is.
#[derive(Clone)]
pub struct RequestHashKey {
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for RequestHashKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestHashKey")
            .field("key", &format_args!("<redacted hmac key>"))
            .finish()
    }
}

impl RequestHashKey {
    /// HKDF-SHA256(ikm = audit key material, salt = none, info =
    /// [`REQUEST_HASH_DOMAIN`]) → 32-byte HMAC key.
    fn derive_from(ikm: &[u8]) -> Self {
        use hkdf::Hkdf;
        let hk = Hkdf::<Sha256>::new(None, ikm);
        let mut okm = Zeroizing::new([0u8; 32]);
        // A 32-byte expansion of HKDF-SHA256 cannot fail (the limit is
        // 255 * HashLen); `expect` documents that instead of hiding it.
        hk.expand(REQUEST_HASH_DOMAIN, &mut *okm)
            .expect("32-byte HKDF-SHA256 expansion is infallible");
        Self { key: okm }
    }

    /// `HMAC-SHA256(key, action_name || 0x00 || canonical_params)`,
    /// hex-encoded: 64 characters, the same width the unsigned hash had, so
    /// the column, the wire format and every length check downstream are
    /// unchanged.
    ///
    /// The message framing is byte-identical to the pre-v4 SHA-256; only the
    /// keying changed. That is deliberate — it keeps the two schemes
    /// comparable in tests (`request_hash_is_not_the_unsigned_sha256`) and
    /// means no caller-visible contract beyond confidentiality moved.
    pub fn request_hash(&self, action_name: &str, canonical_params: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key[..])
            .expect("HMAC-SHA256 accepts any key length");
        mac.update(action_name.as_bytes());
        mac.update(b"\x00");
        mac.update(canonical_params.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}

/// Generate a 32-byte random key and write it to `path` with mode `0o600`.
/// Parent directory is created with mode `0o700` if missing.
fn generate_key_at(path: &Path) -> Result<(), AuditKeyError> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    if let Some(parent) = path.parent() {
        if !parent.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| AuditKeyError::Io {
                    path: parent.to_path_buf(),
                    source: e,
                })?;
        }
    }

    let mut bytes = [0u8; 32];
    fill_random(&mut bytes).map_err(|e| AuditKeyError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;

    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| AuditKeyError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
    f.write_all(&bytes).map_err(|e| AuditKeyError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    f.sync_all().map_err(|e| AuditKeyError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;

    // Write the public key alongside as `<key>.pub` (hex). Not secret: it lets
    // an auditor or aggregator verify the chain without the private key.
    let signing = SigningKey::from_bytes(&bytes);
    let pub_hex = hex::encode(signing.verifying_key().to_bytes());
    bytes.zeroize();
    let mut pub_path = path.as_os_str().to_os_string();
    pub_path.push(".pub");
    std::fs::write(&pub_path, format!("{pub_hex}\n")).map_err(|e| AuditKeyError::Io {
        path: PathBuf::from(pub_path),
        source: e,
    })?;
    Ok(())
}

/// Fill `buf` with bytes from the kernel CSPRNG via `/dev/urandom`.
fn fill_random(buf: &mut [u8]) -> std::io::Result<()> {
    use std::io::Read as _;
    let mut f = std::fs::File::open("/dev/urandom")?;
    f.read_exact(buf)
}

/// Immutable fields hashed into the chain. Status is intentionally absent —
/// see module docs.
///
/// # Security contract — chain-content immutability
///
/// Every field in this struct is captured **once** at INSERT time and baked
/// into `chain_hash = ed25519_sign(canonical(self) || prev_chain_hash, key)`.
/// After the row is written the hash is a one-time commitment: **no field
/// in this struct may ever be mutated in place**.
///
/// `summary` is the field most likely to attract a future "let me just fix
/// that typo" API. **Do not add an `update_summary` (or similar) function.**
/// If a correction is genuinely needed, choose one of the two safe options:
///
/// 1. **Insert a corrective row** — a new transaction row that references the
///    original `transaction_id` in its own `summary`, leaving the original
///    row and its chain hash untouched.
/// 2. **Extend the chain protocol** — introduce a dedicated amendment record
///    type with its own chain link, so that both the original commitment and
///    the correction are auditable.
///
/// Any other approach silently breaks chain integrity: `verify_chain` will
/// flag the modified row as `Broken` because the stored signature will no
/// longer verify against the row's content.
///
/// The canonical serialisation is stable across SQLite/Postgres backends.
/// Each field is emitted as
///
/// ```text
///     <tag-name> 0x1E <tag-value> 0x1F
/// ```
///
/// where `0x1E` is the *tag/value* separator within a single field and `0x1F`
/// is the *field* separator that terminates the field and introduces the
/// next one. We use the ASCII C0 byte values RS (0x1E) and US (0x1F)
/// because they are guaranteed not to appear in any normal text field, but
/// **our role assignment is the inverse of the ASCII C0 convention**
/// (where RS = "record separator" and US = "unit separator"). The names
/// are kept in the source for byte-level traceability against the canonical
/// buffer, not as a claim about ASCII semantics.
///
/// Inside a value, the four
/// bytes `\\`, NUL, `RS`, `US` are escaped to `\\\\`, `\\0`, `\\1E`, `\\1F`
/// respectively. The escape table is **prefix-free** (every escape starts
/// with `\\`), so any value can be injected without ambiguity. See
/// `push_field` for the implementation and tests for the round-trip.
/// Which generation of the canonical row encoding a row was signed under.
///
/// # Why this is an enum and not two `Option` fields
///
/// Adding a field to [`ChainContent`] changes the signed message, so every row
/// written before the change would re-encode differently and report as
/// `Broken`. Chains already exist in the field, and "delete your audit log to
/// upgrade" is not an acceptable migration for an audit log. The stored
/// `chain_version` column therefore selects the encoding **per row**: legacy
/// rows keep the exact bytes they were signed over, new rows carry the
/// identity fields.
///
/// A downgrade is not a hiding place. Rewriting a `V2` row as `LegacyV1` (to
/// erase `caller_role`) makes verification re-encode it without the identity
/// fields, so the stored signature — made over the `V2` message — no longer
/// verifies and the row reports as `Broken`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainIdentity<'a> {
    /// `chain_version = 1`. Written before the identity migration.
    LegacyV1,
    /// `chain_version = 2`. Binds the row to the authenticated caller and to
    /// the approval-event chain tip at insert time.
    V2 {
        /// Role the daemon resolved for the connection that requested this
        /// action (`SO_PEERCRED` for Unix sockets, token for vsock). Signing it
        /// lets an auditor answer which privilege tier asked; naming the account
        /// is v3's `caller_principal`.
        caller_role: &'a str,
        /// `chain_hash` of the last [`EventRow`] at insert time, or `""` when
        /// the event chain is empty. This is the cross-chain binding: because
        /// checkpoints anchor the *transaction* chain tip, a committed
        /// `event_tip` transitively anchors the event chain, so deleting
        /// approval events below it becomes detectable.
        event_tip: &'a str,
    },
    /// `chain_version = 3`. Everything v2 binds, plus the individual account.
    ///
    /// v2 answers "an Admin did this". On a host with two members of
    /// `sysknife-admin` their signed records were indistinguishable, so the
    /// trail could not answer the first question an investigation asks. v3
    /// signs a principal as well.
    V3 {
        /// As v2.
        caller_role: &'a str,
        /// As v2.
        event_tip: &'a str,
        /// Scheme-prefixed identity of the caller, produced by
        /// [`crate::auth::CallerPrincipal`]: `uid:1000` for a Unix-socket peer
        /// whose credentials the kernel attested, `token:vsock` for a vsock
        /// connection authenticated by the pre-shared token, and
        /// `none:unattributed` when the daemon could establish neither.
        ///
        /// The scheme is signed along with the value on purpose. An auditor must
        /// be able to tell a kernel-attested account from a shared secret that
        /// any holder could have presented, and a bare string would erase that
        /// difference.
        caller_principal: &'a str,
    },
    /// `chain_version = 4`. The same field set as v3 — the change is in what
    /// the `request_hash` column *holds*: an HMAC-SHA256 keyed by the audit key
    /// instead of an unsalted SHA-256 (#268). The version bump exists so a row
    /// tells an auditor which scheme its `request_hash` was written under:
    /// on a v1..v3 row the column is still offline-crackable for low-entropy
    /// parameters, on a v4 row it is not.
    V4 {
        /// As v2.
        caller_role: &'a str,
        /// As v2.
        event_tip: &'a str,
        /// As v3.
        caller_principal: &'a str,
    },
}

impl ChainIdentity<'_> {
    /// `chain_version` column value for this encoding.
    pub fn version(&self) -> u32 {
        match self {
            Self::LegacyV1 => CHAIN_VERSION_LEGACY,
            Self::V2 { .. } => CHAIN_VERSION_V2,
            Self::V3 { .. } => CHAIN_VERSION_V3,
            Self::V4 { .. } => CHAIN_VERSION_V4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainContent<'a> {
    pub seq: u64,
    pub key_id: &'a str,
    pub transaction_id: &'a str,
    pub request_id: &'a str,
    pub request_hash: &'a str,
    pub action_name: &'a str,
    pub risk_level: RiskLevel,
    /// Human-readable description of the planned action.
    ///
    /// **Immutable after insert.** This field is included in the chain hash
    /// (see [`ChainContent`] struct-level doc). It MUST NOT be updated after
    /// the row is written — doing so silently invalidates `chain_hash` and
    /// will be detected as `VerifyOutcome::Broken` by `sysknife audit verify`.
    /// See the struct-level security contract for the only safe correction
    /// strategies.
    pub summary: &'a str,
    /// Signed receipt commitment for daemon-created previews. Legacy/imported
    /// rows may be `None`; serialised as empty for wire compatibility.
    pub approval_id: Option<&'a str>,
    /// JSON-canonical (sorted keys) array of warning strings.
    pub warnings_json: &'a str,
    pub created_at: &'a str,
    /// Encoding generation. See [`ChainIdentity`] for why this is per-row.
    pub identity: ChainIdentity<'a>,
}

impl<'a> ChainContent<'a> {
    /// Stable canonical encoding of every field. Within each field the
    /// `0x1E` byte separates tag from value, and `0x1F` terminates the field;
    /// raw NUL becomes the two-byte escape `\0`.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let risk_level_str = match self.risk_level {
            RiskLevel::Low => "low",
            RiskLevel::Medium => "medium",
            RiskLevel::High => "high",
        };
        let approval = self.approval_id.unwrap_or("");

        let mut buf = Vec::with_capacity(512);
        // Each field is `tag 0x1E value 0x1F`; tags make the canonical form
        // self-describing for forensics.
        push_field(&mut buf, "seq", &self.seq.to_string());
        push_field(&mut buf, "key_id", self.key_id);
        push_field(&mut buf, "transaction_id", self.transaction_id);
        push_field(&mut buf, "request_id", self.request_id);
        push_field(&mut buf, "request_hash", self.request_hash);
        push_field(&mut buf, "action_name", self.action_name);
        push_field(&mut buf, "risk_level", risk_level_str);
        push_field(&mut buf, "summary", self.summary);
        push_field(&mut buf, "approval_id", approval);
        push_field(&mut buf, "warnings_json", self.warnings_json);
        push_field(&mut buf, "created_at", self.created_at);
        // Per-generation suffixes are *appended*, so a legacy row's bytes are
        // unchanged and its signature still verifies. The `chain_version` tag
        // leads each suffix, so no generation can alias another: two encodings
        // differ in a signed field, not merely in field count.
        //
        // This is an exhaustive `match`, not a sequence of `if let`s, and that
        // matters more than it looks. With `if let` chains, adding a variant and
        // forgetting its arm compiles fine and silently encodes the new
        // generation byte-identically to `LegacyV1` — signing an aliased message,
        // which is exactly what the tag is supposed to prevent. As a `match`,
        // the same omission is a compile error.
        //
        // Each arm spells its own fields out rather than sharing a helper. The
        // duplication is deliberate: a frozen encoding must be able to stay
        // frozen while a newer one changes.
        match self.identity {
            ChainIdentity::LegacyV1 => {}
            ChainIdentity::V2 {
                caller_role,
                event_tip,
            } => {
                push_field(&mut buf, "chain_version", &CHAIN_VERSION_V2.to_string());
                push_field(&mut buf, "caller_role", caller_role);
                push_field(&mut buf, "event_tip", event_tip);
            }
            ChainIdentity::V3 {
                caller_role,
                event_tip,
                caller_principal,
            } => {
                push_field(&mut buf, "chain_version", &CHAIN_VERSION_V3.to_string());
                push_field(&mut buf, "caller_role", caller_role);
                push_field(&mut buf, "event_tip", event_tip);
                push_field(&mut buf, "caller_principal", caller_principal);
            }
            ChainIdentity::V4 {
                caller_role,
                event_tip,
                caller_principal,
            } => {
                push_field(&mut buf, "chain_version", &CHAIN_VERSION_V4.to_string());
                push_field(&mut buf, "caller_role", caller_role);
                push_field(&mut buf, "event_tip", event_tip);
                push_field(&mut buf, "caller_principal", caller_principal);
            }
        }
        buf
    }
}

/// Append `tag<RS>value<US>` to `buf`, escaping any byte that could otherwise
/// alias one of the framing characters or another escape sequence.
///
/// The escape table is **prefix-free**: every escape starts with `\` (0x5C)
/// followed by a tag that cannot itself be the start of a different escape.
/// Concretely:
///
/// | Raw byte | Escape       |
/// |---------:|--------------|
/// | `\\`     | `\\\\`       |
/// | `\x00`   | `\\0`        |
/// | `\x1E`   | `\\1E`       |
/// | `\x1F`   | `\\1F`       |
///
/// The `\\` escape MUST come first: without it, a field value containing the
/// literal two-byte sequence `\` + `0` would canonicalise to the same bytes
/// as a raw NUL and produce a chain-signature collision.
fn push_field(buf: &mut Vec<u8>, tag: &str, value: &str) {
    buf.extend_from_slice(tag.as_bytes());
    buf.push(0x1E); // tag/value separator (ASCII RS byte, but used inversely — see ChainContent doc)
    for b in value.bytes() {
        match b {
            b'\\' => buf.extend_from_slice(b"\\\\"),
            0x00 => buf.extend_from_slice(b"\\0"),
            0x1E => buf.extend_from_slice(b"\\1E"),
            0x1F => buf.extend_from_slice(b"\\1F"),
            other => buf.push(other),
        }
    }
    buf.push(0x1F); // field terminator (ASCII US byte, but used inversely — see ChainContent doc)
}

/// Result of `verify_chain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// Chain is intact across all rows checked.
    Intact { rows_checked: u64 },
    /// One or more rows fail to chain. First broken row is reported.
    Broken {
        rows_checked: u64,
        first_broken_seq: u64,
        first_broken_transaction_id: String,
        expected: String,
        actual: String,
    },
    /// Verification could not be completed (missing key, unreachable storage,
    /// retired key not on disk, etc.). Distinct from `Broken` — callers map
    /// this to exit code 2.
    CannotVerify { reason: String },
}

/// Process exit code for `sysknife audit verify`.
///
/// `0` intact, `1` broken, `2` cannot-verify. The split between 1 and 2
/// matters: a CI pipeline expecting 0 or 1 must not silently pass on a
/// missing key file.
pub fn outcome_to_exit_code(outcome: &VerifyOutcome) -> i32 {
    match outcome {
        VerifyOutcome::Intact { .. } => 0,
        VerifyOutcome::Broken { .. } => 1,
        VerifyOutcome::CannotVerify { .. } => 2,
    }
}

/// One row's worth of chain data, as fetched from the store.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChainRow {
    pub seq: u64,
    pub key_id: String,
    pub transaction_id: String,
    pub request_id: String,
    pub request_hash: String,
    pub action_name: String,
    pub risk_level: RiskLevel,
    pub summary: String,
    pub approval_id: Option<String>,
    pub warnings_json: String,
    pub created_at: String,
    pub prev_chain_hash: String,
    pub chain_hash: String,
    /// Which encoding this row was signed under. See [`ChainIdentity`].
    pub chain_version: u32,
    /// `NULL` for legacy rows; required for `chain_version` 2 and 3.
    pub caller_role: Option<String>,
    /// `NULL` for legacy rows; required for `chain_version` 2 and 3. May be the
    /// empty string when the event chain was empty at insert time.
    pub event_tip: Option<String>,
    /// `NULL` for rows written before the principal migration (v1 and v2);
    /// required for `chain_version = 3`. Scheme-prefixed, see
    /// [`ChainIdentity::V3`].
    pub caller_principal: Option<String>,
}

/// Invalid input or stored data encountered while selecting rows for export.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainExportError {
    #[error("--since: {0:?} is not a valid RFC 3339 timestamp")]
    InvalidSince(String),
    #[error("audit row {seq} has an invalid RFC 3339 created_at value {created_at:?}")]
    InvalidCreatedAt { seq: u64, created_at: String },
}

/// Validate the timestamp accepted by `sysknife audit export --since`.
pub fn validate_export_since(since: &str) -> Result<(), ChainExportError> {
    chrono::DateTime::parse_from_rfc3339(since)
        .map(|_| ())
        .map_err(|_| ChainExportError::InvalidSince(since.to_string()))
}

/// Select stored chain rows for export while preserving their `seq` order.
///
/// The storage readers return rows in ascending `seq` order. Filtering here,
/// rather than re-encoding any fields, keeps every exported byte-for-byte
/// value (especially `chain_hash` and `warnings_json`) exactly as stored and
/// gives SQLite and PostgreSQL identical `--since` semantics.
pub fn select_chain_rows_for_export(
    rows: Vec<ChainRow>,
    since: Option<&str>,
    limit: Option<u32>,
) -> Result<Vec<ChainRow>, ChainExportError> {
    let since = since
        .map(|value| {
            chrono::DateTime::parse_from_rfc3339(value)
                .map_err(|_| ChainExportError::InvalidSince(value.to_string()))
        })
        .transpose()?;
    let limit = limit.map_or(usize::MAX, |value| value as usize);

    rows.into_iter()
        .filter_map(|row| {
            let keep = match since.as_ref() {
                None => true,
                Some(since) => match chrono::DateTime::parse_from_rfc3339(&row.created_at) {
                    Ok(created_at) => created_at >= *since,
                    Err(_) => {
                        return Some(Err(ChainExportError::InvalidCreatedAt {
                            seq: row.seq,
                            created_at: row.created_at,
                        }));
                    }
                },
            };
            keep.then_some(Ok(row))
        })
        .take(limit)
        .collect()
}

/// Why a stored row's columns do not describe a verifiable encoding.
#[derive(Debug)]
pub(crate) enum RowIdentityError {
    /// The row claims an encoding this binary does not know how to reproduce.
    /// Genuinely unverifiable, not evidence of tampering — an older binary
    /// reading a newer chain lands here.
    UnknownVersion(u32),
    /// The row claims an identity encoding (2 or 3) but is missing one of its
    /// columns. For v3 that includes a blank `caller_principal`, treated as
    /// absent: a row naming nobody must not pass for one naming an account.
    /// No message can be reconstructed, and the shape is self-contradictory,
    /// so this counts as a detected break rather than an inability to check.
    MissingField(&'static str),
}

impl ChainRow {
    /// Recover the encoding this row was signed under, so a caller can rebuild
    /// the exact message that produced `chain_hash`.
    pub(crate) fn identity(&self) -> Result<ChainIdentity<'_>, RowIdentityError> {
        match self.chain_version {
            CHAIN_VERSION_LEGACY => Ok(ChainIdentity::LegacyV1),
            CHAIN_VERSION_V2 => Ok(ChainIdentity::V2 {
                caller_role: self
                    .caller_role
                    .as_deref()
                    .ok_or(RowIdentityError::MissingField("caller_role"))?,
                event_tip: self
                    .event_tip
                    .as_deref()
                    .ok_or(RowIdentityError::MissingField("event_tip"))?,
            }),
            CHAIN_VERSION_V3 => Ok(ChainIdentity::V3 {
                caller_role: self
                    .caller_role
                    .as_deref()
                    .ok_or(RowIdentityError::MissingField("caller_role"))?,
                event_tip: self
                    .event_tip
                    .as_deref()
                    .ok_or(RowIdentityError::MissingField("event_tip"))?,
                // An empty principal is treated as absent: a v3 row must name
                // who asked, and "" names nobody. Accepting it would let a
                // blank pass for an identity.
                caller_principal: self
                    .caller_principal
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .ok_or(RowIdentityError::MissingField("caller_principal"))?,
            }),
            CHAIN_VERSION_V4 => Ok(ChainIdentity::V4 {
                caller_role: self
                    .caller_role
                    .as_deref()
                    .ok_or(RowIdentityError::MissingField("caller_role"))?,
                event_tip: self
                    .event_tip
                    .as_deref()
                    .ok_or(RowIdentityError::MissingField("event_tip"))?,
                // As v3: a v4 row names the account that asked.
                caller_principal: self
                    .caller_principal
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .ok_or(RowIdentityError::MissingField("caller_principal"))?,
            }),
            other => Err(RowIdentityError::UnknownVersion(other)),
        }
    }
}

/// Verify a chain using the daemon's key. Verification uses the **public** key
/// (so it proves, but cannot forge) and also asserts every row was written
/// under this key generation (`key_id`).
pub fn verify_chain(key: &AuditKey, rows: &[ChainRow]) -> VerifyOutcome {
    verify_rows(&key.verifying_key(), Some(key.key_id()), rows)
}

/// Verify a chain with only the hex-encoded Ed25519 **public** key. This is the
/// auditor / aggregator path: it proves the chain without the private key and
/// cannot be used to forge entries. `key_id` is not checked — the public key
/// itself identifies the signer.
pub fn verify_chain_with_pubkey(verifying_key_hex: &str, rows: &[ChainRow]) -> VerifyOutcome {
    match parse_verifying_key(verifying_key_hex) {
        Some(vk) => verify_rows(&vk, None, rows),
        None => VerifyOutcome::CannotVerify {
            reason: format!(
                "invalid public key hex ({} chars); expected 64 hex chars of a \
                 32-byte Ed25519 public key",
                verifying_key_hex.len()
            ),
        },
    }
}

fn parse_verifying_key(hex_str: &str) -> Option<VerifyingKey> {
    let bytes = hex::decode(hex_str.trim()).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    VerifyingKey::from_bytes(&arr).ok()
}

/// SHA-256 fingerprint of a hex-encoded Ed25519 public key (#619), or `None` when
/// the hex is not a 32-byte key.
///
/// The single definition of the fingerprint. The daemon's own key reports through
/// [`AuditKey::fingerprint_hex`], and `sysknife audit verify` computes the
/// fingerprint of the key file it is about to trust through this same function, so
/// the two sides cannot drift into disagreeing about what a fingerprint is.
pub fn fingerprint_of_verifying_key_hex(hex_str: &str) -> Option<String> {
    let key = parse_verifying_key(hex_str)?;
    Some(hex::encode(Sha256::digest(key.to_bytes())))
}

/// Verify a stored hex signature over a row's message. Any malformed signature
/// (bad hex, wrong length, invalid point) is a failed check, never a panic.
fn signature_ok(vk: &VerifyingKey, msg: &[u8], sig_hex: &str) -> bool {
    let Ok(bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(arr): Result<[u8; 64], _> = bytes.try_into() else {
        return false;
    };
    vk.verify_strict(msg, &Signature::from_bytes(&arr)).is_ok()
}

/// What the walk learned about one row, apart from its `prev_chain_hash` link,
/// which [`walk_chain`] checks for every row before asking.
enum RowCheck {
    /// The signature reproduces under the loaded key.
    Verified,
    /// This build cannot decide either way: an encoding it does not know, or a
    /// `key_id` it does not hold whose signature the loaded key does not
    /// reproduce. Evidence of neither tampering nor integrity.
    Unverifiable(String),
    /// Provably not what the daemon signed.
    Broken { expected: String, actual: String },
}

/// The linkage columns every chained table shares.
trait ChainLink {
    fn seq(&self) -> u64;
    fn transaction_id(&self) -> &str;
    fn prev_chain_hash(&self) -> &str;
    fn chain_hash(&self) -> &str;
}

impl ChainLink for ChainRow {
    fn seq(&self) -> u64 {
        self.seq
    }
    fn transaction_id(&self) -> &str {
        &self.transaction_id
    }
    fn prev_chain_hash(&self) -> &str {
        &self.prev_chain_hash
    }
    fn chain_hash(&self) -> &str {
        &self.chain_hash
    }
}

impl ChainLink for EventRow {
    fn seq(&self) -> u64 {
        self.seq
    }
    fn transaction_id(&self) -> &str {
        &self.transaction_id
    }
    fn prev_chain_hash(&self) -> &str {
        &self.prev_chain_hash
    }
    fn chain_hash(&self) -> &str {
        &self.chain_hash
    }
}

/// Walk `rows` in seq order: check each row's `prev_chain_hash` link, then ask
/// `check` about its signature. Returns the first provable break, else
/// `CannotVerify` if any row could not be checked, else `Intact`.
///
/// An unverifiable row does not end the walk. It used to: one edited
/// `chain_version` or `key_id` column returned `CannotVerify` at that row, so a
/// forged summary or a deleted row anywhere after it went unseen and the
/// operator was told to fetch a newer build. Changing either column leaves every
/// `chain_hash` as it was, so a checkpoint anchor comparing the tip could not
/// see it either. Now the walk records the row, keeps its `chain_hash` as the
/// link the next row must point at, and carries on, so a break later in the
/// chain still reports `Broken`. Linkage across the skipped row stays checked:
/// the next row signs its `prev_chain_hash`, so deleting the row after the
/// skipped one, or inserting one beside it, still breaks a verifiable row.
fn walk_chain<R: ChainLink>(rows: &[R], mut check: impl FnMut(&R) -> RowCheck) -> VerifyOutcome {
    let mut last_hash = "";
    let mut rows_checked = 0u64;
    let mut first_unverifiable: Option<String> = None;
    let mut unverifiable = 0u64;
    for row in rows {
        if row.prev_chain_hash() != last_hash {
            return VerifyOutcome::Broken {
                rows_checked,
                first_broken_seq: row.seq(),
                first_broken_transaction_id: row.transaction_id().to_string(),
                expected: format!("prev_chain_hash={last_hash}"),
                actual: format!("prev_chain_hash={}", row.prev_chain_hash()),
            };
        }
        match check(row) {
            RowCheck::Verified => rows_checked += 1,
            RowCheck::Unverifiable(reason) => {
                unverifiable += 1;
                first_unverifiable.get_or_insert(reason);
            }
            RowCheck::Broken { expected, actual } => {
                return VerifyOutcome::Broken {
                    rows_checked,
                    first_broken_seq: row.seq(),
                    first_broken_transaction_id: row.transaction_id().to_string(),
                    expected,
                    actual,
                };
            }
        }
        last_hash = row.chain_hash();
    }
    match first_unverifiable {
        None => VerifyOutcome::Intact { rows_checked },
        Some(first) => VerifyOutcome::CannotVerify {
            reason: format!(
                "{first}; {unverifiable} row(s) could not be checked, \
                 {rows_checked} other row(s) verified and every link is intact"
            ),
        },
    }
}

/// A signature the loaded key did not reproduce. Conceded as unverifiable only
/// when the row names a key generation other than the loaded one; otherwise it
/// is a break. The loaded key has been tried first on purpose: with one key
/// epoch today, a row it reproduces is authentic whatever its `key_id` says,
/// because `key_id` is inside the signed message.
fn failed_signature(
    what: &str,
    seq: u64,
    key_id: &str,
    expect_key_id: Option<&str>,
    chain_hash: &str,
) -> RowCheck {
    match expect_key_id {
        Some(kid) if key_id != kid => RowCheck::Unverifiable(format!(
            "{what} seq={seq} uses key_id={key_id:?} but only {kid:?} is loaded, \
             and the loaded key does not reproduce its signature; epoch keys not yet supported"
        )),
        _ => RowCheck::Broken {
            expected: "valid ed25519 signature".to_string(),
            actual: chain_hash.to_string(),
        },
    }
}

/// Walk `rows` in seq order, verifying each row's signature with `vk` and its
/// `prev_chain_hash` linkage. See [`walk_chain`] for how a row this build
/// cannot check is handled. When `expect_key_id` is `Some`, a row carrying a
/// different `key_id` is still tried against `vk` before it is conceded.
fn verify_rows(vk: &VerifyingKey, expect_key_id: Option<&str>, rows: &[ChainRow]) -> VerifyOutcome {
    walk_chain(rows, |row| {
        let identity = match row.identity() {
            Ok(identity) => identity,
            Err(RowIdentityError::UnknownVersion(v)) => {
                return RowCheck::Unverifiable(format!(
                    "row seq={} declares chain_version={v}, which this binary cannot \
                     reproduce (it understands {CHAIN_VERSION_LEGACY}..={CHAIN_VERSION_CURRENT}); \
                     verify with a build at least as new as the one that wrote the chain",
                    row.seq
                ));
            }
            Err(RowIdentityError::MissingField(field)) => {
                // Report the version the row itself declares. Formatting
                // CHAIN_VERSION_CURRENT here sent an operator investigating a
                // v2 row to the wrong encoding, and got worse every time the
                // newest version moved.
                let stored = match field {
                    "caller_role" => row.caller_role.as_deref(),
                    "event_tip" => row.event_tip.as_deref(),
                    "caller_principal" => row.caller_principal.as_deref(),
                    _ => None,
                };
                return RowCheck::Broken {
                    expected: format!(
                        "chain_version={} row carrying a non-empty {field}",
                        row.chain_version
                    ),
                    // An empty column and an absent one send an operator to
                    // different SQL, so they must not print the same way.
                    actual: match stored {
                        None => format!("{field}=NULL"),
                        Some("") => format!("{field}='' (empty, not NULL)"),
                        Some(other) => format!("{field}={other:?}"),
                    },
                };
            }
        };
        let content = ChainContent {
            seq: row.seq,
            key_id: &row.key_id,
            transaction_id: &row.transaction_id,
            request_id: &row.request_id,
            request_hash: &row.request_hash,
            action_name: &row.action_name,
            risk_level: row.risk_level,
            summary: &row.summary,
            approval_id: row.approval_id.as_deref(),
            warnings_json: &row.warnings_json,
            created_at: &row.created_at,
            identity,
        };
        let msg = chain_message(&content, &row.prev_chain_hash);
        if signature_ok(vk, &msg, &row.chain_hash) {
            RowCheck::Verified
        } else {
            failed_signature("row", row.seq, &row.key_id, expect_key_id, &row.chain_hash)
        }
    })
}

// ── Approval-event chain ─────────────────────────────────────────────────────

/// A lifecycle event on an approval receipt.
///
/// The `transactions` chain commits to the *authorisation decision* at preview
/// time. It says nothing about whether a human ever approved, whether that
/// approval was spent, or whether it was retracted — those live in
/// `transaction_approvals`, a plain mutable table. Deleting a row from it used
/// to leave `sysknife audit verify` reporting `Intact`, so the record that an
/// approval happened was the one part of the trail an attacker could erase
/// without leaving a mark. These events are chained so that erasure breaks a
/// signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEventKind {
    /// A receipt was minted for a queued transaction.
    ApprovalGranted,
    /// A receipt was spent to move a transaction into `Running`.
    ApprovalConsumed,
    /// An undelivered receipt was retracted before it could be spent.
    ApprovalRevoked,
    /// A transaction reached the state named by this variant.
    ///
    /// The outcome lives in the `kind`, so it is covered by the event
    /// signature. `transactions.status` is an ordinary mutable column: anyone
    /// who can `UPDATE` that table could rewrite a job that ran to completion
    /// as canceled, and the chain had nothing to disagree with. One variant per
    /// state rather than a free-text field keeps `as_str` returning a stable
    /// `&'static str`, which is what every already-written signature commits to.
    StatusQueued,
    StatusRunning,
    StatusSucceeded,
    StatusFailed,
    StatusCanceled,
    StatusRolledBack,
    StatusNeedsReboot,
}

impl From<sysknife_types::JobState> for AuditEventKind {
    fn from(state: sysknife_types::JobState) -> Self {
        use sysknife_types::JobState as S;
        match state {
            S::Queued => Self::StatusQueued,
            S::Running => Self::StatusRunning,
            S::Succeeded => Self::StatusSucceeded,
            S::Failed => Self::StatusFailed,
            S::Canceled => Self::StatusCanceled,
            S::RolledBack => Self::StatusRolledBack,
            S::NeedsReboot => Self::StatusNeedsReboot,
        }
    }
}

impl AuditEventKind {
    /// Every variant, in the order they were introduced.
    ///
    /// `parse_event_kind` reads this list, so a variant missing from it is not
    /// a compile error: it verifies as a broken chain at runtime, on a row the
    /// daemon itself wrote. The previous version of that function carried the
    /// comment "exhaustive by construction: the match below fails to compile if
    /// a variant is added without a spelling here" over an array literal, where
    /// adding a variant compiles perfectly well. Adding the status kinds is
    /// what showed the claim was false, and `every_variant_is_in_all` below is
    /// the exhaustive match that makes it true.
    pub const ALL: &'static [AuditEventKind] = &[
        Self::ApprovalGranted,
        Self::ApprovalConsumed,
        Self::ApprovalRevoked,
        Self::StatusQueued,
        Self::StatusRunning,
        Self::StatusSucceeded,
        Self::StatusFailed,
        Self::StatusCanceled,
        Self::StatusRolledBack,
        Self::StatusNeedsReboot,
    ];

    /// Stored and signed spelling. Stable on the wire — changing one of these
    /// strings invalidates every event signature already written.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ApprovalGranted => "approval_granted",
            Self::ApprovalConsumed => "approval_consumed",
            Self::ApprovalRevoked => "approval_revoked",
            Self::StatusQueued => "status_queued",
            Self::StatusRunning => "status_running",
            Self::StatusSucceeded => "status_succeeded",
            Self::StatusFailed => "status_failed",
            Self::StatusCanceled => "status_canceled",
            Self::StatusRolledBack => "status_rolled_back",
            Self::StatusNeedsReboot => "status_needs_reboot",
        }
    }
}

/// Encoding generation of an approval-event row, mirroring what
/// [`ChainIdentity`] does for transaction rows: the `audit_events.chain_version`
/// column selects, per row, which message its signature was made over, so rows
/// written by an older binary keep verifying (#249).
///
/// A downgrade is not a hiding place, for the same reason as on the transaction
/// chain: rewriting a `V2` row as `LegacyV1` (to erase `caller_principal`)
/// makes verification re-encode it without the identity fields, the stored
/// signature no longer matches, and the row reports `Broken`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventIdentity<'a> {
    /// `chain_version = 1`. The six-field encoding every event row written
    /// before the approver-identity migration was signed under. It stays
    /// byte-identical forever: historical rows have to keep verifying.
    LegacyV1,
    /// `chain_version = 2`. Appends the account that performed this event's
    /// operation — the approver on `approval_granted`, the executor on
    /// `approval_consumed`, the revoker on `approval_revoked`. Status events
    /// stay `LegacyV1`: they are written from spawned execution tasks with no
    /// caller attribution in scope, and signing an account the code cannot
    /// see would be a signed guess.
    V2 {
        /// Scheme-prefixed identity rendered by [`crate::auth::CallerPrincipal`]
        /// (`uid:1000`, `token:vsock`, `none:unattributed`). The scheme is
        /// signed along with the value for the same reason as on the
        /// transaction chain: the evidence classes differ in strength and an
        /// auditor must be able to tell them apart.
        caller_principal: &'a str,
    },
}

impl EventIdentity<'_> {
    /// `chain_version` column value for this encoding.
    pub fn version(&self) -> u32 {
        match self {
            Self::LegacyV1 => EVENT_VERSION_LEGACY,
            Self::V2 { .. } => EVENT_VERSION_V2,
        }
    }
}

/// Immutable content of one approval event, signed into the event chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventContent<'a> {
    pub seq: u64,
    pub key_id: &'a str,
    pub kind: AuditEventKind,
    pub transaction_id: &'a str,
    /// The receipt digest the event concerns. Binds the event to the specific
    /// receipt, so swapping in a different approval's digest breaks the
    /// signature.
    pub receipt_digest: &'a str,
    pub created_at: &'a str,
    /// Encoding generation. See [`EventIdentity`] for why this is per-row.
    pub identity: EventIdentity<'a>,
}

impl EventContent<'_> {
    /// Canonical encoding, using the same prefix-free field framing as
    /// [`ChainContent::canonical_bytes`].
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        push_field(&mut buf, "seq", &self.seq.to_string());
        push_field(&mut buf, "key_id", self.key_id);
        push_field(&mut buf, "kind", self.kind.as_str());
        push_field(&mut buf, "transaction_id", self.transaction_id);
        push_field(&mut buf, "receipt_digest", self.receipt_digest);
        push_field(&mut buf, "created_at", self.created_at);
        // Per-generation suffixes are *appended*, so a legacy row's bytes are
        // unchanged and its signature still verifies — the same contract
        // `ChainContent::canonical_bytes` documents, for the same reason. The
        // match is exhaustive so a new generation that forgets its arm is a
        // compile error rather than a silent alias of `LegacyV1`.
        match self.identity {
            EventIdentity::LegacyV1 => {}
            EventIdentity::V2 { caller_principal } => {
                push_field(&mut buf, "event_version", &EVENT_VERSION_V2.to_string());
                push_field(&mut buf, "caller_principal", caller_principal);
            }
        }
        buf
    }
}

fn event_message(content: &EventContent, prev_chain_hash: &str) -> Vec<u8> {
    let mut msg = EVENT_DOMAIN.to_vec();
    msg.extend_from_slice(&content.canonical_bytes());
    msg.extend_from_slice(prev_chain_hash.as_bytes());
    msg
}

impl AuditKey {
    /// Compute the event-chain signature for `content` linked to
    /// `prev_chain_hash`. Separate domain tag from rows and checkpoints, so an
    /// event signature can never be replayed as a transaction row.
    pub fn event_hash(&self, content: &EventContent, prev_chain_hash: &str) -> String {
        hex::encode(
            self.signing
                .sign(&event_message(content, prev_chain_hash))
                .to_bytes(),
        )
    }
}

/// One approval event as fetched from the store.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EventRow {
    pub seq: u64,
    pub key_id: String,
    /// Stored spelling of an [`AuditEventKind`]. Kept as a string so an
    /// unrecognised value read from the database is a verification failure
    /// rather than a deserialisation panic.
    pub kind: String,
    pub transaction_id: String,
    pub receipt_digest: String,
    pub created_at: String,
    pub prev_chain_hash: String,
    pub chain_hash: String,
    /// Encoding generation this row was signed under. `1` for every row
    /// written before the approver-identity migration — see [`EventIdentity`].
    pub chain_version: u32,
    /// Account that performed this event's operation, when the row was signed
    /// under an encoding that carries one. `None` (or blank) on legacy rows;
    /// a blank on a `chain_version = 2` row is a detected break, mirroring the
    /// transaction chain's rule that a row naming nobody must not pass for
    /// one naming an account.
    pub caller_principal: Option<String>,
}

impl EventRow {
    /// Recover the encoding this row was signed under, so verification can
    /// rebuild the exact message that produced `chain_hash`. Mirrors
    /// `ChainRow::identity`, including the blank-principal guard.
    pub(crate) fn identity(&self) -> Result<EventIdentity<'_>, RowIdentityError> {
        match self.chain_version {
            EVENT_VERSION_LEGACY => Ok(EventIdentity::LegacyV1),
            EVENT_VERSION_V2 => Ok(EventIdentity::V2 {
                caller_principal: self
                    .caller_principal
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .ok_or(RowIdentityError::MissingField("caller_principal"))?,
            }),
            other => Err(RowIdentityError::UnknownVersion(other)),
        }
    }
}

/// Verify the approval-event chain with the daemon's key.
pub fn verify_event_chain(key: &AuditKey, rows: &[EventRow]) -> VerifyOutcome {
    verify_event_rows(&key.verifying_key(), Some(key.key_id()), rows)
}

/// Verify the approval-event chain with only the exported public key.
pub fn verify_event_chain_with_pubkey(verifying_key_hex: &str, rows: &[EventRow]) -> VerifyOutcome {
    match parse_verifying_key(verifying_key_hex) {
        Some(vk) => verify_event_rows(&vk, None, rows),
        None => VerifyOutcome::CannotVerify {
            reason: format!(
                "invalid public key hex ({} chars); expected 64 hex chars of a \
                 32-byte Ed25519 public key",
                verifying_key_hex.len()
            ),
        },
    }
}

fn verify_event_rows(
    vk: &VerifyingKey,
    expect_key_id: Option<&str>,
    rows: &[EventRow],
) -> VerifyOutcome {
    walk_chain(rows, |row| {
        // An unknown `kind` cannot be re-encoded, so it can never reproduce a
        // valid signature. Report it as the break it is instead of guessing.
        let Some(kind) = parse_event_kind(&row.kind) else {
            return RowCheck::Broken {
                expected: "a known event kind".to_string(),
                actual: format!("kind={:?}", row.kind),
            };
        };
        // Recover the per-row encoding, mirroring the transaction chain's
        // split: a version this binary cannot reproduce is genuinely
        // unverifiable (an older binary reading a newer chain), while a
        // self-contradictory row — a v2 encoding with no principal to sign —
        // is a detected break, not an inability to check.
        let identity = match row.identity() {
            Ok(identity) => identity,
            Err(RowIdentityError::UnknownVersion(v)) => {
                return RowCheck::Unverifiable(format!(
                    "event seq={} declares chain_version={v}, which this binary cannot \
                     reproduce (it understands {EVENT_VERSION_LEGACY}..={EVENT_VERSION_CURRENT}); \
                     verify with a build at least as new as the one that wrote the chain",
                    row.seq
                ));
            }
            Err(RowIdentityError::MissingField(field)) => {
                return RowCheck::Broken {
                    expected: format!(
                        "a non-empty {field} on a chain_version={} row",
                        row.chain_version
                    ),
                    actual: format!("{field}={:?}", row.caller_principal),
                };
            }
        };
        let content = EventContent {
            seq: row.seq,
            key_id: &row.key_id,
            kind,
            transaction_id: &row.transaction_id,
            receipt_digest: &row.receipt_digest,
            created_at: &row.created_at,
            identity,
        };
        if signature_ok(
            vk,
            &event_message(&content, &row.prev_chain_hash),
            &row.chain_hash,
        ) {
            RowCheck::Verified
        } else {
            failed_signature(
                "event",
                row.seq,
                &row.key_id,
                expect_key_id,
                &row.chain_hash,
            )
        }
    })
}

fn parse_event_kind(raw: &str) -> Option<AuditEventKind> {
    AuditEventKind::ALL
        .iter()
        .copied()
        .find(|kind| kind.as_str() == raw)
}

/// Whether each transaction's mutable `status` column still agrees with the
/// newest `status_*` event chained for it.
///
/// `ChainContent` does not sign `status`, deliberately: the chain protects the
/// authorisation decision captured at insert, not the live execution state. The
/// consequence was that anyone who could `UPDATE` the transactions table could
/// rewrite a completed job as canceled and every check still reported `Intact`.
/// The outcome is an event now, and this is the comparison that uses it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum StatusOutcome {
    /// Every row's status column matches its newest chained status event.
    Agrees { rows_checked: u64 },
    /// At least one row disagrees. `detail` names the transactions.
    Disagrees { detail: String },
    /// The check failed to read statuses, or historical writes have no signed
    /// status event. An approval
    /// revocation alone does not prove cancellation, so do not invent a
    /// matching outcome or report that absence as proven tampering.
    CannotVerify { detail: String },
}

/// One transaction's inputs to the status cross-check, as a backend reads them.
#[derive(Debug, Clone)]
pub(crate) struct StatusEvidence {
    pub transaction_id: String,
    /// The live, unsigned `status` column.
    pub status: sysknife_types::JobState,
    /// Kind of the newest `status_*` event chained for this transaction.
    pub newest_status_event: Option<String>,
    /// Whether an `approval_consumed` event is chained for it.
    pub approval_consumed: bool,
    /// The row was written before its store chained status events at all, so
    /// a missing event is history rather than evidence. Always `false` on
    /// SQLite, whose terminal transitions have chained since 0.19.0. On
    /// Postgres, which chained none through 0.26.1, it marks the rows that
    /// existed when migration 5 ran.
    pub predates_status_events: bool,
}

/// Compare each row's live status with its newest chained status event.
///
/// The one implementation of the rules both backends apply. Signed
/// contradictions are broken. A `Running` or `Canceled` row with no status
/// event is inconclusive, because claims, cancellations and sweeps chained
/// none before 0.26.0 on SQLite. Any other non-queued row with no status event
/// is a contradiction, unless it predates status events in its store.
pub(crate) fn status_outcome(rows: impl IntoIterator<Item = StatusEvidence>) -> StatusOutcome {
    use sysknife_types::JobState;
    let mut disagreements = Vec::new();
    let mut unproven = Vec::new();
    let mut checked: u64 = 0;
    for row in rows {
        checked += 1;
        let StatusEvidence {
            transaction_id: id,
            status: state,
            newest_status_event,
            approval_consumed: consumed,
            predates_status_events,
        } = row;
        // Pre-fix claims and cancellations did not chain a status event.
        // Their exact current outcome cannot be inferred from approval
        // lifecycle events: revocation also legitimately leaves Queued,
        // and consumption says nothing about eventual completion.
        let Some(newest) = newest_status_event else {
            if state == JobState::Queued && consumed {
                disagreements.push(format!(
                    "{id}: status is Queued but a chained approval_consumed event proves it left Queued"
                ));
            } else if matches!(state, JobState::Running | JobState::Canceled) {
                unproven.push(format!(
                    "{id}: status is {state:?} and no status event was ever chained; \
                     historical writes cannot establish the execution outcome"
                ));
            } else if state != JobState::Queued && predates_status_events {
                unproven.push(format!(
                    "{id}: status is {state:?} on a row written before this store \
                     chained status events; nothing signed records its outcome"
                ));
            } else if state != JobState::Queued {
                disagreements.push(format!(
                    "{id}: status is {state:?} but no status event was ever chained; \
                     terminal outcomes require a signed status event"
                ));
            }
            continue;
        };
        let expected = AuditEventKind::from(state).as_str();
        if newest != expected {
            disagreements.push(format!(
                "{id}: status column says {state:?} ({expected}) and the newest \
                 chained status event is {newest}"
            ));
        }
    }
    if !disagreements.is_empty() {
        StatusOutcome::Disagrees {
            detail: disagreements.join("; "),
        }
    } else if !unproven.is_empty() {
        StatusOutcome::CannotVerify {
            detail: unproven.join("; "),
        }
    } else {
        StatusOutcome::Agrees {
            rows_checked: checked,
        }
    }
}

/// Exit code for the status cross-check, on the same scale as
/// [`outcome_to_exit_code`]. A disagreement is a detected tamper, not an
/// inconclusive read: both sides were present and they contradict each other.
pub fn status_outcome_to_exit_code(outcome: &StatusOutcome) -> i32 {
    match outcome {
        StatusOutcome::Agrees { .. } => 0,
        StatusOutcome::Disagrees { .. } => 1,
        StatusOutcome::CannotVerify { .. } => 2,
    }
}

/// Result of checking that the transaction chain's committed `event_tip`
/// values are still reproducible from the event chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingOutcome {
    /// Every committed tip is present in the event chain.
    Consistent { bindings_checked: u64 },
    /// The transaction or approval-event rows could not be read, so the
    /// cross-chain binding check did not run.
    NotChecked,
    /// A transaction row committed to an event tip that no longer exists —
    /// approval events were deleted from the end of the event chain, which the
    /// event chain walk alone cannot see.
    MissingEvent {
        transaction_seq: u64,
        event_tip: String,
    },
}

/// Check the cross-chain binding: each `chain_version = 2` transaction row
/// signs the event-chain tip as of its insert, so a later deletion of trailing
/// approval events leaves a tip that can no longer be found.
///
/// This is what extends checkpoint anchoring to the event chain for free: the
/// checkpoints commit to the transaction tip, the transaction rows commit to
/// event tips. Events appended *after* the last transaction row are still
/// unanchored until the next row is written — the same bounded tail exposure
/// the transaction chain has between checkpoints.
pub fn verify_event_binding(tx_rows: &[ChainRow], event_rows: &[EventRow]) -> BindingOutcome {
    let known: std::collections::HashSet<&str> = event_rows
        .iter()
        .map(|row| row.chain_hash.as_str())
        .collect();
    let mut bindings_checked = 0u64;
    for row in tx_rows {
        let Some(tip) = row.event_tip.as_deref() else {
            continue;
        };
        if tip.is_empty() {
            continue;
        }
        if !known.contains(tip) {
            return BindingOutcome::MissingEvent {
                transaction_seq: row.seq,
                event_tip: tip.to_string(),
            };
        }
        bindings_checked += 1;
    }
    BindingOutcome::Consistent { bindings_checked }
}

/// Everything `sysknife audit verify` checks, in one value.
///
/// Three independent questions, deliberately not collapsed into one enum:
/// is the authorisation record intact, is the approval record intact, and do
/// the two still agree. Collapsing them would let a clean transaction chain
/// mask a tampered approval trail in the summary line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerification {
    pub chain: VerifyOutcome,
    pub events: VerifyOutcome,
    pub binding: BindingOutcome,
    /// How many rows can name the account that acted, and why the rest cannot.
    ///
    /// Reported separately because `Intact` alone would be true and misleading: a
    /// host where every connection failed attribution produces a chain that
    /// verifies perfectly and answers "who acted" with nobody. The verdict is
    /// about tampering; this census is about how much the trail can tell you.
    ///
    /// `None` when the store could not be read at all, so no census was taken: a
    /// missing database, an unopenable one, an absent key. A readable but empty
    /// store is `Some`, with every count zero.
    ///
    /// Deliberately not a census of zero rows for the unreadable case: "nothing
    /// is known about attribution" and "the chain holds no rows" are different
    /// claims, and a zero that means the first reads as the second, which is the
    /// exact confusion this census exists to end.
    pub attribution: Option<AttributionCensus>,
    /// Whether `transactions.status` still agrees with the chained outcome.
    ///
    /// `None` where the check could not run rather than a verdict it did not
    /// reach: the comparison needs the live status column, so the pure
    /// `verify_all` functions leave it unset and the store that holds the
    /// column fills it in (the CLI for SQLite, `PostgresStore` for Postgres).
    /// Reporting `Agrees` there would be a claim nobody checked, which is the
    /// shape this whole module exists to refuse.
    pub status: Option<StatusOutcome>,
}

/// What one row's principal column can attest, given the encoding that signed it.
///
/// Four outcomes, because the remedies differ and an audit report that collapses
/// them tells the operator to do the wrong thing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowStanding {
    /// A `chain_version = 3` or `4` row whose signed principal names an account.
    NamesAccount,
    /// A `chain_version = 3` or `4` row signing `none:unattributed`: the daemon
    /// tried to attribute the connection and could not.
    AttributionFailed,
    /// Nothing the signature covers. A v1 or v2 row, whose encoding had no
    /// principal field, or a v3/v4 row with a blank column, which also verifies
    /// as `Broken` once the walk reaches it.
    NotRecorded,
    /// Nothing here that a signature vouches for. Three sources: the column is
    /// populated on an encoding that does not sign it, or the value is one this
    /// binary cannot read back as something the daemon could have written, or the
    /// row declares an encoding this build does not know, in which case the
    /// principal may be absent or held somewhere this build cannot see.
    ///
    /// This build never writes any of those, so the first two are evidence of an
    /// out-of-band write and the third of a newer daemon. None of them is evidence
    /// of who acted.
    Unattested,
}

/// Which encoding, if any, signs the `caller_principal` column, and therefore
/// whether the column may be believed.
///
/// This is the load-bearing check in the census. [`ChainContent::canonical_bytes`]
/// pushes `caller_principal` into the signed bytes **only** in the v3 and v4
/// arms, so on a v1 or v2 row that column is unsigned free space: anyone with
/// write access to the table can set it to `uid:0` and the chain still verifies
/// `Intact`, because there is no signature over it to break. Bucketing by the
/// column instead of by the encoding would let a plain `UPDATE` manufacture
/// attribution, which is a worse failure than the one this census was written
/// to fix. Losing attribution is a gap; inventing it is a lie.
fn standing(row: &ChainRow) -> RowStanding {
    // Empty treated as absent, and nothing trimmed, so this agrees with
    // `ChainRow::identity` exactly: it filters on `is_empty` and no more. An
    // earlier version trimmed first, which sent a whitespace-only v3 principal
    // into "written before the column existed" -- a row that in fact verifies
    // Intact and is an anomaly worth investigating. The schema stores `''` as
    // well as `NULL`, and `verify_chain` prints those two differently on purpose,
    // so both are reachable on real data.
    let stored = row.caller_principal.as_deref().filter(|p| !p.is_empty());
    match row.chain_version {
        CHAIN_VERSION_LEGACY | CHAIN_VERSION_V2 => match stored {
            None => RowStanding::NotRecorded,
            Some(_) => RowStanding::Unattested,
        },
        CHAIN_VERSION_V3 | CHAIN_VERSION_V4 => match stored {
            None => RowStanding::NotRecorded,
            Some(p) => match crate::auth::CallerPrincipal::classify(p) {
                crate::auth::PrincipalClaim::Account => RowStanding::NamesAccount,
                crate::auth::PrincipalClaim::AttributionFailed => RowStanding::AttributionFailed,
                crate::auth::PrincipalClaim::Unrecognized => RowStanding::Unattested,
            },
        },
        // An encoding this binary does not know, which is any value outside 1..=4:
        // a newer daemon's, or a corrupt column. `verify_rows` already counts
        // such a row as unverifiable, and the census must not claim an account
        // either, because this binary cannot say which fields that encoding signs
        // -- including whether it signs this column at all.
        _ => RowStanding::Unattested,
    }
}

/// Attribution census over every transaction row read.
///
/// Counted over all rows, not only the ones that verified, so a chain that
/// breaks at row 5 still reports what the remaining rows *claim* about who
/// acted. Those claims are only as good as the chain verdict beside them: unless
/// it is `Intact`, treat every count here as unproven, and note that
/// [`Self::rows`] can then exceed the verdict's `rows_checked`. A row past the
/// break may be perfectly authentic -- a deleted or reordered row breaks the link
/// while leaving every later signature valid -- so the surplus is the part of the
/// trail this command cannot vouch for, not proof of forgery. [`Self::rows`]
/// exists so a reader can see that gap instead of inferring it.
///
/// One counter is not enough, because a row can name no account for reasons with
/// different remedies. `none:unattributed` says the daemon tried and failed on a
/// host that could have attributed the call, which is a configuration problem to
/// chase in the daemon log. A v1 or v2 row says the encoding had no principal
/// field when the row was signed, which is history and cannot be repaired:
/// backfilling it would rewrite the bytes the signature covers. An unattested
/// value says something wrote to the column that should not have.
///
/// Splitting them keeps the report honest on an upgraded database. A single
/// "unattributed" count of `0` over a chain of pre-v3 rows reads as "every
/// action is attributed" when in fact none of them is.
///
/// Fields are private and [`Self::of`] is the only constructor that reads rows, so
/// a census cannot state totals that contradict the rows it describes.
/// `from_counts_for_tests` is the one other way to build one, and it is
/// not for production. That is not hypothetical tidiness: in 0.3.0 the MCP report
/// built its own all-zero attribution count on the `cannot_verify` path, where a
/// real count had already been computed, and the MCP tool and `audit verify
/// --json` then published different numbers for one database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttributionCensus {
    named: u64,
    attribution_failed: u64,
    not_recorded: u64,
    unattested: u64,
    rows: u64,
}

impl AttributionCensus {
    /// Count the rows. The only way to obtain a census of real data.
    pub fn of(tx_rows: &[ChainRow]) -> Self {
        let mut census = Self {
            named: 0,
            attribution_failed: 0,
            not_recorded: 0,
            unattested: 0,
            rows: tx_rows.len() as u64,
        };
        for row in tx_rows {
            match standing(row) {
                RowStanding::NamesAccount => census.named += 1,
                RowStanding::AttributionFailed => census.attribution_failed += 1,
                RowStanding::NotRecorded => census.not_recorded += 1,
                RowStanding::Unattested => census.unattested += 1,
            }
        }
        census
    }

    /// Rows whose signed principal names an account (`uid:` or `token:`).
    ///
    /// Names an *account*, which is not a person: see `SECURITY.md` on shared
    /// logins, `su`, uid reuse, and on `token:vsock` proving possession of a
    /// file.
    pub fn named(&self) -> u64 {
        self.named
    }

    /// Rows signing `none:unattributed`, the daemon's admission that it could
    /// not name the caller.
    pub fn attribution_failed(&self) -> u64 {
        self.attribution_failed
    }

    /// Rows with no principal the signature covers, normally written before the
    /// column existed.
    pub fn not_recorded(&self) -> u64 {
        self.not_recorded
    }

    /// Rows carrying a principal no signature vouches for. Non-zero means
    /// investigate: nothing in SysKnife writes such a value.
    pub fn unattested(&self) -> u64 {
        self.unattested
    }

    /// Rows censused.
    ///
    /// The four row outcomes partition the rows, and [`Self::of`]
    /// increments exactly one bucket per row, so this equals their sum. State the
    /// partition rather than the arithmetic: a fifth bucket keeps the partition
    /// true, and any sum written out by hand somewhere else would not survive it.
    pub fn rows(&self) -> u64 {
        self.rows
    }

    /// Rows that name no account, for any reason. What an operator asking "can
    /// this trail tell me who acted" has to subtract.
    ///
    /// Subtraction rather than addition on purpose: a fifth *non-naming* bucket
    /// cannot make this number stale, whereas summing the reasons would need
    /// editing here too. A future bucket that does name an account would have to
    /// be added to `named` instead, which is why `named` is the one counter this
    /// subtracts.
    pub fn unnamed(&self) -> u64 {
        self.rows - self.named
    }

    /// Build a census from counts, for rendering tests only.
    ///
    /// Behind the `test-support` feature rather than merely `#[doc(hidden)]`, which
    /// hides a function from documentation but not from callers. The CLI renderers
    /// live in another crate, where `cfg(test)` does not reach, and making them
    /// build signed `ChainRow` fixtures to assert on one line of prose would buy no
    /// safety; enabling the feature only as a dev-dependency keeps the door shut
    /// for production builds. [`Self::of`] is the constructor that reads rows.
    ///
    /// Panics if the counts overflow `u64`, rather than wrapping into a census
    /// whose `rows` is smaller than its buckets and whose [`Self::unnamed`] would
    /// then underflow.
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_counts_for_tests(
        named: u64,
        attribution_failed: u64,
        not_recorded: u64,
        unattested: u64,
    ) -> Self {
        let rows = named
            .checked_add(attribution_failed)
            .and_then(|n| n.checked_add(not_recorded))
            .and_then(|n| n.checked_add(unattested))
            .expect("census counts must not overflow u64");
        Self {
            named,
            attribution_failed,
            not_recorded,
            unattested,
            rows,
        }
    }
}

impl AuditVerification {
    /// Worst result across all available checks.
    ///
    /// A detected tamper (`1`) outranks an inability to check (`2`): if the
    /// chain is provably broken, reporting "could not verify" because some
    /// *other* check was inconclusive would understate what is known.
    pub fn exit_code(&self) -> i32 {
        let mut codes = vec![
            outcome_to_exit_code(&self.chain),
            outcome_to_exit_code(&self.events),
            binding_outcome_to_exit_code(&self.binding),
        ];
        // Only when the check actually ran. An unset status must not push the
        // verdict either way.
        if let Some(status) = &self.status {
            codes.push(status_outcome_to_exit_code(status));
        }
        if codes.contains(&1) {
            1
        } else if codes.contains(&2) {
            2
        } else {
            0
        }
    }
}

/// Run all three checks with the daemon's key.
pub fn verify_all(
    key: &AuditKey,
    tx_rows: &[ChainRow],
    event_rows: &[EventRow],
) -> AuditVerification {
    AuditVerification {
        chain: verify_chain(key, tx_rows),
        events: verify_event_chain(key, event_rows),
        binding: verify_event_binding(tx_rows, event_rows),
        attribution: Some(AttributionCensus::of(tx_rows)),
        status: None,
    }
}

/// Run all three checks with only the exported public key (the auditor path).
pub fn verify_all_with_pubkey(
    verifying_key_hex: &str,
    tx_rows: &[ChainRow],
    event_rows: &[EventRow],
) -> AuditVerification {
    AuditVerification {
        chain: verify_chain_with_pubkey(verifying_key_hex, tx_rows),
        events: verify_event_chain_with_pubkey(verifying_key_hex, event_rows),
        binding: verify_event_binding(tx_rows, event_rows),
        attribution: Some(AttributionCensus::of(tx_rows)),
        status: None,
    }
}

/// Exit code for the binding check, on the same scale as
/// [`outcome_to_exit_code`]: a missing event is a detected tamper (`1`), while
/// a check that could not run is inconclusive (`2`).
pub fn binding_outcome_to_exit_code(outcome: &BindingOutcome) -> i32 {
    match outcome {
        BindingOutcome::Consistent { .. } => 0,
        BindingOutcome::NotChecked => 2,
        BindingOutcome::MissingEvent { .. } => 1,
    }
}

// ── Signed checkpoints (external anchoring / tail-truncation detection) ──────

/// A signed commitment to the chain tip at a point in time. Periodically
/// emitted and anchored to an independent, append-only sink (a separate
/// database, a WORM store, or an RFC 3161 timestamp) so that a later attempt to
/// rewrite or **truncate** the local chain is detectable: the anchored
/// `(seq, chain_tip)` can no longer be reproduced from the shortened chain.
///
/// This is the Certificate-Transparency "signed checkpoint" idiom. The
/// signature is Ed25519 over the canonical `(seq, chain_tip, created_at)`, so
/// an auditor verifies it with only the public key.
///
/// A `Checkpoint` value carries no validity guarantee on its own: validity is
/// established solely by [`verify_checkpoints`] under the public key. A
/// checkpoint loaded from a sink is untrusted input until verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// `seq` of the chain tip this checkpoint commits to (the last row at
    /// emit time).
    pub seq: u64,
    /// `chain_hash` of the row at `seq` (the committed chain tip).
    pub chain_tip: String,
    /// RFC 3339 timestamp when the checkpoint was signed.
    pub created_at: String,
    /// Hex Ed25519 signature over `canonical(seq, chain_tip, created_at)`.
    pub signature: String,
}

/// Canonical message signed into a checkpoint. Reuses the prefix-free field
/// framing so the encoding is unambiguous and stable across backends.
fn checkpoint_message(seq: u64, chain_tip: &str, created_at: &str) -> Vec<u8> {
    // Leading domain tag: separates checkpoint signatures from row signatures
    // (see `chain_message`) so the two contexts can never cross-verify.
    let mut buf = CHECKPOINT_DOMAIN.to_vec();
    push_field(&mut buf, "seq", &seq.to_string());
    push_field(&mut buf, "chain_tip", chain_tip);
    push_field(&mut buf, "created_at", created_at);
    buf
}

impl AuditKey {
    /// Sign a checkpoint committing to `(seq, chain_tip)` at `created_at`.
    pub fn sign_checkpoint(&self, seq: u64, chain_tip: &str, created_at: &str) -> Checkpoint {
        let sig = self
            .signing
            .sign(&checkpoint_message(seq, chain_tip, created_at));
        Checkpoint {
            seq,
            chain_tip: chain_tip.to_string(),
            created_at: created_at.to_string(),
            signature: hex::encode(sig.to_bytes()),
        }
    }
}

/// Result of checking anchored checkpoints against the current chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointOutcome {
    /// Every checkpoint's signature is valid and its committed tip is still
    /// present in the chain at the committed `seq`.
    Consistent { checkpoints_checked: u64 },
    /// A checkpoint signature failed to verify under the public key.
    BadSignature { seq: u64 },
    /// A checkpoint commits to a `seq` no longer present in the chain — the
    /// chain has been **truncated** below a previously anchored tip.
    Truncated {
        checkpoint_seq: u64,
        current_max_seq: u64,
    },
    /// A checkpoint's committed `chain_tip` does not match the chain's
    /// `chain_hash` at that `seq` — the chain was **rewritten**.
    TipMismatch {
        seq: u64,
        anchored: String,
        actual: String,
    },
    /// Could not verify (e.g. malformed public key).
    CannotVerify { reason: String },
}

/// Verify anchored `checkpoints` against `rows` (the current chain) with the
/// hex **public** key. Detects truncation (a checkpoint seq no longer in the
/// chain) and rewrite (tip mismatch at a checkpoint seq). `rows` must be in
/// seq order. This is the anti-root guarantee: a host attacker who shortens or
/// edits the local chain cannot reproduce a previously anchored signed tip.
pub fn verify_checkpoints(
    verifying_key_hex: &str,
    rows: &[ChainRow],
    checkpoints: &[Checkpoint],
) -> CheckpointOutcome {
    let vk = match parse_verifying_key(verifying_key_hex) {
        Some(vk) => vk,
        None => {
            return CheckpointOutcome::CannotVerify {
                reason: format!("invalid public key hex ({} chars)", verifying_key_hex.len()),
            };
        }
    };
    // `rows` is seq-sorted (ORDER BY seq ASC in the store; chain build order in
    // tests), so the tip seq is the last element and we can binary-search below.
    let current_max_seq = rows.last().map(|r| r.seq).unwrap_or(0);
    let mut checked = 0u64;
    for cp in checkpoints {
        let msg = checkpoint_message(cp.seq, &cp.chain_tip, &cp.created_at);
        if !signature_ok(&vk, &msg, &cp.signature) {
            return CheckpointOutcome::BadSignature { seq: cp.seq };
        }
        match rows.binary_search_by_key(&cp.seq, |r| r.seq) {
            Ok(idx) if rows[idx].chain_hash == cp.chain_tip => {}
            Ok(idx) => {
                return CheckpointOutcome::TipMismatch {
                    seq: cp.seq,
                    anchored: cp.chain_tip.clone(),
                    actual: rows[idx].chain_hash.clone(),
                };
            }
            Err(_) => {
                return CheckpointOutcome::Truncated {
                    checkpoint_seq: cp.seq,
                    current_max_seq,
                };
            }
        }
        checked += 1;
    }
    CheckpointOutcome::Consistent {
        checkpoints_checked: checked,
    }
}

/// Process exit code for `sysknife audit checkpoint` verification, mirroring
/// [`outcome_to_exit_code`]: `0` consistent, `1` a detected tamper (bad
/// signature / truncation / rewrite), `2` cannot-verify (e.g. malformed public
/// key). The 1-vs-2 split matters for CI exactly as it does for chain verify.
pub fn checkpoint_outcome_to_exit_code(outcome: &CheckpointOutcome) -> i32 {
    match outcome {
        CheckpointOutcome::Consistent { .. } => 0,
        CheckpointOutcome::BadSignature { .. }
        | CheckpointOutcome::Truncated { .. }
        | CheckpointOutcome::TipMismatch { .. } => 1,
        CheckpointOutcome::CannotVerify { .. } => 2,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn audit_key_env_resolution_is_centralised() {
        const INLINE_RESOLUTION: &str = "std::env::var(\"SYSKNIFE_AUDIT_KEY_PATH\")";
        let daemon_src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let cli_src =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/sysknife-cli/src");

        let mut roots = vec![daemon_src.clone(), cli_src.clone()];
        let mut files_checked = 0;
        while let Some(dir) = roots.pop() {
            for entry in std::fs::read_dir(&dir).expect("source directory must be readable") {
                let path = entry.expect("source entry must be readable").path();
                if path.is_dir() {
                    roots.push(path);
                    continue;
                }
                if path.extension().and_then(|ext| ext.to_str()) != Some("rs")
                    || path == daemon_src.join("audit_chain.rs")
                {
                    continue;
                }
                files_checked += 1;
                let source = std::fs::read_to_string(&path).expect("Rust source must be readable");
                assert!(
                    !source.contains(INLINE_RESOLUTION),
                    "{} must resolve the audit key through resolve_audit_key_path",
                    path.display()
                );
            }
        }
        assert!(
            files_checked >= 60,
            "source walk unexpectedly checked only {files_checked} Rust files"
        );
    }

    /// The exhaustiveness the old comment claimed and did not have.
    ///
    /// This match is over the enum, so adding a variant without an arm fails
    /// to compile here. The assertion then fails if the arm exists but the
    /// variant was never added to `ALL`, which is the case that used to reach
    /// production: `parse_event_kind` returns `None`, and a row the daemon
    /// wrote itself verifies as a broken chain.
    #[test]
    fn every_variant_is_in_all() {
        fn spelling(kind: AuditEventKind) -> &'static str {
            match kind {
                AuditEventKind::ApprovalGranted => "approval_granted",
                AuditEventKind::ApprovalConsumed => "approval_consumed",
                AuditEventKind::ApprovalRevoked => "approval_revoked",
                AuditEventKind::StatusQueued => "status_queued",
                AuditEventKind::StatusRunning => "status_running",
                AuditEventKind::StatusSucceeded => "status_succeeded",
                AuditEventKind::StatusFailed => "status_failed",
                AuditEventKind::StatusCanceled => "status_canceled",
                AuditEventKind::StatusRolledBack => "status_rolled_back",
                AuditEventKind::StatusNeedsReboot => "status_needs_reboot",
            }
        }
        for kind in AuditEventKind::ALL {
            assert_eq!(
                spelling(*kind),
                kind.as_str(),
                "as_str and the exhaustive table disagree about {kind:?}"
            );
            assert_eq!(
                parse_event_kind(kind.as_str()),
                Some(*kind),
                "{kind:?} does not round-trip, so a row carrying it verifies as broken"
            );
        }
        // Every spelling the match knows must be reachable through ALL. A
        // variant added to the match and forgotten in ALL fails right here.
        for kind in AuditEventKind::ALL {
            assert!(
                AuditEventKind::ALL
                    .iter()
                    .any(|k| k.as_str() == spelling(*kind)),
                "{kind:?} has a spelling and is not reachable through ALL"
            );
        }
        assert!(
            parse_event_kind("not_a_kind").is_none(),
            "an unknown kind must not parse, or the check inspects nothing"
        );
    }

    use super::*;

    fn fixed_key() -> AuditKey {
        AuditKey::from_bytes(vec![0x42; 32])
    }

    fn sample_content<'a>(seq: u64, txid: &'a str) -> ChainContent<'a> {
        ChainContent {
            seq,
            key_id: CURRENT_KEY_ID,
            transaction_id: txid,
            request_id: "req-1",
            request_hash: "hash-abc",
            action_name: "UpdateSystem",
            risk_level: RiskLevel::High,
            summary: "Upgrade",
            approval_id: None,
            warnings_json: "[]",
            created_at: "2026-04-24T12:00:00Z",
            identity: ChainIdentity::V2 {
                caller_role: "Dev",
                event_tip: "",
            },
        }
    }

    // ── chain_hash determinism + linkage ──────────────────────────────────

    #[test]
    fn same_inputs_yield_same_hash() {
        let key = fixed_key();
        let h1 = key.chain_hash(&sample_content(1, "txa"), "");
        let h2 = key.chain_hash(&sample_content(1, "txa"), "");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), HASH_HEX_LEN);
    }

    #[test]
    fn different_seq_yields_different_hash() {
        let key = fixed_key();
        let h1 = key.chain_hash(&sample_content(1, "txa"), "");
        let h2 = key.chain_hash(&sample_content(2, "txa"), "");
        assert_ne!(h1, h2);
    }

    #[test]
    fn different_prev_hash_yields_different_hash() {
        let key = fixed_key();
        let h1 = key.chain_hash(&sample_content(1, "txa"), "");
        let h2 = key.chain_hash(&sample_content(1, "txa"), "deadbeef");
        assert_ne!(h1, h2);
    }

    #[test]
    fn different_keys_yield_different_hashes() {
        let key1 = AuditKey::from_bytes(vec![0x01; 32]);
        let key2 = AuditKey::from_bytes(vec![0x02; 32]);
        let h1 = key1.chain_hash(&sample_content(1, "txa"), "");
        let h2 = key2.chain_hash(&sample_content(1, "txa"), "");
        assert_ne!(h1, h2);
    }

    // ── canonical encoding stability ──────────────────────────────────────

    #[test]
    fn canonical_bytes_have_stable_field_order() {
        let c = sample_content(1, "txa");
        let bytes = c.canonical_bytes();
        let s = String::from_utf8_lossy(&bytes);
        // Tags must appear in a fixed order.
        let order = [
            "seq",
            "key_id",
            "transaction_id",
            "request_id",
            "request_hash",
            "action_name",
            "risk_level",
            "summary",
            "approval_id",
            "warnings_json",
            "created_at",
        ];
        let mut last_idx = 0;
        for tag in order {
            let idx = s.find(tag).unwrap_or_else(|| panic!("missing {tag}"));
            assert!(idx >= last_idx, "{tag} out of order");
            last_idx = idx;
        }
    }

    #[test]
    fn nul_bytes_in_field_value_are_escaped() {
        let mut c = sample_content(1, "txa");
        let summary = "before\0after";
        c.summary = summary;
        let bytes = c.canonical_bytes();
        // Raw NUL must NOT appear; escape sequence must.
        assert!(!bytes.contains(&0x00));
        assert!(String::from_utf8_lossy(&bytes).contains("before\\0after"));
    }

    /// Backslash-NUL collision regression: an attacker who could craft a
    /// row with `summary = "before\\0after"` (literal backslash + zero) must
    /// NOT produce the same canonical bytes as one with raw `\x00`. Without
    /// the `\\` → `\\\\` escape, the two collide and the attacker can
    /// substitute one for the other while the chain hash matches.
    #[test]
    fn literal_backslash_zero_does_not_collide_with_raw_nul_escape() {
        let mut a = sample_content(1, "txa");
        a.summary = "before\\0after"; // literal backslash + '0'
        let mut b = sample_content(1, "txa");
        b.summary = "before\0after"; // raw NUL
        assert_ne!(
            a.canonical_bytes(),
            b.canonical_bytes(),
            "backslash escape must run before NUL escape to prevent collision"
        );
    }

    fn key_for_collision_test() -> AuditKey {
        AuditKey::from_bytes(vec![0xab; 32])
    }

    #[test]
    fn literal_backslash_zero_chain_hash_differs_from_raw_nul() {
        let key = key_for_collision_test();
        let mut a = sample_content(1, "txa");
        a.summary = "before\\0after";
        let mut b = sample_content(1, "txa");
        b.summary = "before\0after";
        assert_ne!(
            key.chain_hash(&a, ""),
            key.chain_hash(&b, ""),
            "chain signature must distinguish escape from raw byte"
        );
    }

    // ── verify_chain ──────────────────────────────────────────────────────

    /// Materialise the stored row that `content` would produce, so a test
    /// never hand-copies field-by-field and accidentally signs one thing while
    /// storing another.
    fn row_for(content: &ChainContent<'_>, prev: &str, chain_hash: String) -> ChainRow {
        let (chain_version, caller_role, event_tip, caller_principal) = match content.identity {
            ChainIdentity::LegacyV1 => (CHAIN_VERSION_LEGACY, None, None, None),
            ChainIdentity::V2 {
                caller_role,
                event_tip,
            } => (
                CHAIN_VERSION_V2,
                Some(caller_role.to_string()),
                Some(event_tip.to_string()),
                None,
            ),
            ChainIdentity::V3 {
                caller_role,
                event_tip,
                caller_principal,
            } => (
                CHAIN_VERSION_V3,
                Some(caller_role.to_string()),
                Some(event_tip.to_string()),
                Some(caller_principal.to_string()),
            ),
            ChainIdentity::V4 {
                caller_role,
                event_tip,
                caller_principal,
            } => (
                CHAIN_VERSION_V4,
                Some(caller_role.to_string()),
                Some(event_tip.to_string()),
                Some(caller_principal.to_string()),
            ),
        };
        ChainRow {
            seq: content.seq,
            key_id: content.key_id.to_string(),
            transaction_id: content.transaction_id.to_string(),
            request_id: content.request_id.to_string(),
            request_hash: content.request_hash.to_string(),
            action_name: content.action_name.to_string(),
            risk_level: content.risk_level,
            summary: content.summary.to_string(),
            approval_id: content.approval_id.map(str::to_string),
            warnings_json: content.warnings_json.to_string(),
            created_at: content.created_at.to_string(),
            prev_chain_hash: prev.to_string(),
            chain_hash,
            chain_version,
            caller_role,
            event_tip,
            caller_principal,
        }
    }

    fn build_chain(key: &AuditKey, count: usize) -> Vec<ChainRow> {
        let mut rows = Vec::with_capacity(count);
        let mut prev = String::new();
        for i in 0..count {
            let seq = (i + 1) as u64;
            let txid = format!("tx{i}");
            let content = sample_content(seq, &txid);
            let hash = key.chain_hash(&content, &prev);
            rows.push(row_for(&content, &prev, hash.clone()));
            prev = hash;
        }
        rows
    }

    #[test]
    fn exported_chain_row_json_round_trips_without_changing_the_signature() {
        let key = fixed_key();
        let row = build_chain(&key, 1).remove(0);

        let json = serde_json::to_string(&row).expect("chain row serializes");
        let decoded: ChainRow = serde_json::from_str(&json).expect("chain row deserializes");

        assert_eq!(decoded, row);
        assert_eq!(decoded.chain_hash.as_bytes(), row.chain_hash.as_bytes());
    }

    #[test]
    fn exported_chain_row_uses_the_stored_column_contract_and_json_nulls() {
        let key = fixed_key();
        let mut row = build_chain(&key, 1).remove(0);
        row.approval_id = None;
        row.caller_role = None;
        row.event_tip = None;
        row.caller_principal = None;

        let value = serde_json::to_value(&row).expect("chain row serializes");
        let object = value.as_object().expect("chain row is a JSON object");
        let keys: Vec<&str> = object.keys().map(String::as_str).collect();

        assert_eq!(
            keys,
            vec![
                "action_name",
                "approval_id",
                "caller_principal",
                "caller_role",
                "chain_hash",
                "chain_version",
                "created_at",
                "event_tip",
                "key_id",
                "prev_chain_hash",
                "request_hash",
                "request_id",
                "risk_level",
                "seq",
                "summary",
                "transaction_id",
                "warnings_json",
            ]
        );
        for optional in [
            "approval_id",
            "caller_role",
            "event_tip",
            "caller_principal",
        ] {
            assert!(object[optional].is_null(), "{optional} must be JSON null");
        }
        assert!(!object.contains_key("argv"));
        assert!(!object.contains_key("outcome"));
        assert!(!object.contains_key("signature"));
    }

    #[test]
    fn export_since_is_inclusive_and_limit_preserves_chain_order() {
        let key = fixed_key();
        let mut rows = build_chain(&key, 4);
        for (row, created_at) in rows.iter_mut().zip([
            "2026-08-19T09:00:00Z",
            "2026-08-19T10:00:00Z",
            "2026-08-19T11:00:00Z",
            "2026-08-19T12:00:00Z",
        ]) {
            row.created_at = created_at.to_string();
        }

        let selected =
            select_chain_rows_for_export(rows, Some("2026-08-19T10:00:00+00:00"), Some(2)).unwrap();

        assert_eq!(
            selected.iter().map(|row| row.seq).collect::<Vec<_>>(),
            [2, 3]
        );
    }

    #[test]
    fn export_rejects_an_invalid_since_timestamp() {
        let error = select_chain_rows_for_export(Vec::new(), Some("last Tuesday"), None)
            .expect_err("invalid --since must fail before reading rows");
        assert!(matches!(error, ChainExportError::InvalidSince(_)));
    }

    // ── caller identity in the signed content ─────────────────────────────

    #[test]
    fn caller_role_is_covered_by_the_row_signature() {
        // The whole point of the v2 encoding: two rows identical except for
        // who asked must not share a signature, or the chain cannot answer
        // "which role requested this".
        let key = fixed_key();
        let mut dev = sample_content(1, "txa");
        dev.identity = ChainIdentity::V2 {
            caller_role: "Dev",
            event_tip: "",
        };
        let mut boot = sample_content(1, "txa");
        boot.identity = ChainIdentity::V2 {
            caller_role: "Boot",
            event_tip: "",
        };
        assert_ne!(key.chain_hash(&dev, ""), key.chain_hash(&boot, ""));
    }

    #[test]
    fn event_tip_is_covered_by_the_row_signature() {
        let key = fixed_key();
        let mut empty = sample_content(1, "txa");
        empty.identity = ChainIdentity::V2 {
            caller_role: "Dev",
            event_tip: "",
        };
        let mut bound = sample_content(1, "txa");
        bound.identity = ChainIdentity::V2 {
            caller_role: "Dev",
            event_tip: "abc123",
        };
        assert_ne!(key.chain_hash(&empty, ""), key.chain_hash(&bound, ""));
    }

    #[test]
    fn a_legacy_row_written_before_the_migration_still_verifies() {
        // The migration contract. A chain written by v0.2.12 or earlier has no
        // caller_role column; re-encoding those rows with an empty identity
        // would report every historical row as Broken, i.e. an upgrade would
        // look exactly like a compromise.
        let key = fixed_key();
        let mut content = sample_content(1, "tx-legacy");
        content.identity = ChainIdentity::LegacyV1;
        let hash = key.chain_hash(&content, "");
        let row = row_for(&content, "", hash);
        assert_eq!(row.chain_version, CHAIN_VERSION_LEGACY);
        assert_eq!(row.caller_role, None);
        assert_eq!(
            verify_chain(&key, &[row]),
            VerifyOutcome::Intact { rows_checked: 1 }
        );
    }

    // ── v3: the row names the account, not just the role ──────────────────

    /// The point of the encoding: two callers who share a role must produce
    /// distinguishable signed records. If the principal were unsigned, or merely
    /// stored, this would pass while proving nothing.
    #[test]
    fn two_admins_are_distinguishable_in_the_signed_record() {
        let key = fixed_key();
        let mut alice = sample_content(1, "tx-alice");
        alice.identity = ChainIdentity::V3 {
            caller_role: "admin",
            event_tip: "",
            caller_principal: "uid:1000",
        };
        let mut bob = sample_content(1, "tx-alice");
        bob.identity = ChainIdentity::V3 {
            caller_role: "admin",
            event_tip: "",
            caller_principal: "uid:1001",
        };

        assert_ne!(
            key.chain_hash(&alice, ""),
            key.chain_hash(&bob, ""),
            "identical rows differing only in principal must sign differently, \
             otherwise the chain still cannot answer which account acted"
        );
    }

    /// Rewriting the stored principal must break verification. A field that can
    /// be edited after the fact records nothing an auditor can rely on.
    #[test]
    fn editing_the_stored_principal_breaks_the_row() {
        let key = fixed_key();
        let mut content = sample_content(1, "tx1");
        content.identity = ChainIdentity::V3 {
            caller_role: "admin",
            event_tip: "",
            caller_principal: "uid:1000",
        };
        let hash = key.chain_hash(&content, "");
        let mut row = row_for(&content, "", hash);
        row.caller_principal = Some("uid:0".to_string());

        assert!(
            matches!(verify_chain(&key, &[row]), VerifyOutcome::Broken { .. }),
            "a principal swapped to root must not verify"
        );
    }

    /// Downgrade is the other direction of the same attack: strip the principal
    /// and claim the row was written under v2, hiding which account acted. The
    /// v3 message signed a different byte string, so it cannot verify as v2.
    #[test]
    fn downgrading_a_v3_row_to_v2_to_hide_the_account_breaks_it() {
        let key = fixed_key();
        let mut content = sample_content(1, "tx1");
        content.identity = ChainIdentity::V3 {
            caller_role: "admin",
            event_tip: "",
            caller_principal: "uid:1000",
        };
        let hash = key.chain_hash(&content, "");
        let mut row = row_for(&content, "", hash);
        row.chain_version = CHAIN_VERSION_V2;
        row.caller_principal = None;

        assert!(
            matches!(verify_chain(&key, &[row]), VerifyOutcome::Broken { .. }),
            "a v3 row relabelled as v2 must not verify"
        );
    }

    /// A v3 row with no principal is self-contradictory, and so is one whose
    /// principal is blank: both claim an encoding that names an account while
    /// naming none. Treated as a break, not as "cannot verify", because the row
    /// contradicts itself rather than being written by a newer binary.
    #[test]
    fn a_v3_row_without_a_usable_principal_is_broken() {
        let key = fixed_key();
        let mut content = sample_content(1, "tx1");
        content.identity = ChainIdentity::V3 {
            caller_role: "admin",
            event_tip: "",
            caller_principal: "uid:1000",
        };
        let hash = key.chain_hash(&content, "");

        for absent in [None, Some(String::new())] {
            let mut row = row_for(&content, "", hash.clone());
            row.caller_principal = absent.clone();
            assert!(
                matches!(verify_chain(&key, &[row]), VerifyOutcome::Broken { .. }),
                "a v3 row with principal {absent:?} must be reported as broken"
            );
        }
    }

    /// A row *signed with* a blank principal must be rejected, and this is the
    /// only test that can prove the guard exists.
    ///
    /// The sibling test that blanks a stored principal proves something weaker:
    /// that row was signed with `uid:1000`, so it fails on signature mismatch
    /// whether or not `identity()` filters empties. Here the signature is
    /// perfectly valid for the blank principal, so the row verifies unless the
    /// filter refuses it. Without the guard a daemon could sign rows that name
    /// nobody and every one of them would report as intact.
    #[test]
    fn a_row_signed_with_a_blank_principal_is_rejected_even_though_it_signs() {
        let key = fixed_key();
        let mut content = sample_content(1, "tx-blank");
        content.identity = ChainIdentity::V3 {
            caller_role: "admin",
            event_tip: "",
            caller_principal: "",
        };
        let hash = key.chain_hash(&content, "");
        // Derived from the very content that was signed, so every other field
        // matches by construction. Building it by hand is how the first version
        // of this test came to pass for the wrong reason: a mismatched seq made
        // the row fail on signature, guard or no guard.
        let row = row_for(&content, "", hash);
        assert_eq!(
            row.caller_principal.as_deref(),
            Some(""),
            "fixture must store the blank principal it signed"
        );
        assert_eq!(row.chain_version, CHAIN_VERSION_V3);
        assert!(
            matches!(verify_chain(&key, &[row]), VerifyOutcome::Broken { .. }),
            "a v3 row naming nobody must be broken, not accepted"
        );
    }

    /// An attribution failure is a legitimate, verifiable identity: the daemon
    /// admits it could not name the caller, signs that admission, and the chain
    /// stays intact. If this ever reports Broken, every honest row on a host
    /// where `SO_PEERCRED` fails becomes a false tamper report.
    #[test]
    fn a_row_recording_an_attribution_failure_verifies() {
        let key = fixed_key();
        let principal = crate::auth::CallerPrincipal::Unattributed.as_signed_str();
        let mut content = sample_content(1, "tx-unattributed");
        content.identity = ChainIdentity::V3 {
            caller_role: "observer",
            event_tip: "",
            caller_principal: &principal,
        };
        let hash = key.chain_hash(&content, "");
        let row = row_for(&content, "", hash);

        assert_eq!(
            verify_chain(&key, &[row]),
            VerifyOutcome::Intact { rows_checked: 1 }
        );
    }

    /// The realistic database after two upgrades: legacy rows, v2 rows, then v3
    /// rows, all in one chain. Every generation has to keep verifying, which is
    /// the whole reason the encoding is selected per row.
    #[test]
    fn a_chain_spanning_all_four_encodings_verifies() {
        let key = fixed_key();
        let mut rows = Vec::new();
        let mut prev = String::new();
        for (i, identity) in [
            ChainIdentity::LegacyV1,
            ChainIdentity::V2 {
                caller_role: "dev",
                event_tip: "",
            },
            ChainIdentity::V3 {
                caller_role: "admin",
                event_tip: "",
                caller_principal: "uid:1000",
            },
            ChainIdentity::V3 {
                caller_role: "admin",
                event_tip: "",
                caller_principal: "token:vsock",
            },
            ChainIdentity::V4 {
                caller_role: "admin",
                event_tip: "",
                caller_principal: "uid:1000",
            },
        ]
        .into_iter()
        .enumerate()
        {
            let txid = format!("tx{i}");
            let mut content = sample_content((i + 1) as u64, &txid);
            content.identity = identity;
            let hash = key.chain_hash(&content, &prev);
            rows.push(row_for(&content, &prev, hash.clone()));
            prev = hash;
        }

        assert_eq!(
            verify_chain(&key, &rows),
            VerifyOutcome::Intact { rows_checked: 5 }
        );
    }

    /// Build a chain from a list of identities, signing each row properly, so no
    /// test signs one thing and stores another.
    fn chain_of(key: &AuditKey, identities: Vec<ChainIdentity<'_>>) -> Vec<ChainRow> {
        let mut rows = Vec::new();
        let mut prev = String::new();
        for (i, identity) in identities.into_iter().enumerate() {
            let txid = format!("tx{i}");
            let mut content = sample_content((i + 1) as u64, &txid);
            content.identity = identity;
            let hash = key.chain_hash(&content, &prev);
            rows.push(row_for(&content, &prev, hash.clone()));
            prev = hash;
        }
        rows
    }

    /// The census has to distinguish *why* a row names no account, because the
    /// reasons have different remedies: a `none:unattributed` row means
    /// `SO_PEERCRED` failed on a host that could have attributed it, while a v1
    /// or v2 row means the encoding had no principal field at the time it was
    /// signed. Reporting only the first understates an upgraded database.
    ///
    /// Every bucket gets a distinct count, so no permutation of the four can
    /// satisfy this assertion. The first version used 2/1/2 and still passed with
    /// the `named` and `not_recorded` arms swapped.
    #[test]
    fn the_census_separates_attribution_failures_from_encodings_without_the_field() {
        let key = fixed_key();
        let unattributed = crate::auth::CallerPrincipal::Unattributed.as_signed_str();
        let rows = chain_of(
            &key,
            vec![
                ChainIdentity::LegacyV1,
                ChainIdentity::V2 {
                    caller_role: "dev",
                    event_tip: "",
                },
                ChainIdentity::V3 {
                    caller_role: "admin",
                    event_tip: "",
                    caller_principal: "uid:1000",
                },
                ChainIdentity::V3 {
                    caller_role: "admin",
                    event_tip: "",
                    caller_principal: "uid:1001",
                },
                ChainIdentity::V3 {
                    caller_role: "admin",
                    event_tip: "",
                    caller_principal: "token:vsock",
                },
                ChainIdentity::V3 {
                    caller_role: "observer",
                    event_tip: "",
                    caller_principal: &unattributed,
                },
            ],
        );

        let verification = verify_all(&key, &rows, &[]);
        assert_eq!(
            verification.chain,
            VerifyOutcome::Intact { rows_checked: 6 },
            "every encoding must keep verifying; the census is not a verdict"
        );
        let census = verification
            .attribution
            .expect("rows were read, so a census was taken");
        assert_eq!(census.named(), 3);
        assert_eq!(census.attribution_failed(), 1);
        assert_eq!(census.not_recorded(), 2);
        assert_eq!(census.unattested(), 0);
        assert_eq!(census.rows(), 6);
        assert_eq!(
            census.unnamed(),
            3,
            "three of the six rows cannot name an account, by either reason"
        );
    }

    /// The forgery this census must not enable.
    ///
    /// `ChainContent::canonical_bytes` signs `caller_principal` in the v3 and
    /// v4 arms, so on a v1 or v2 row the column is unsigned free space. Anyone with write access
    /// to the table can set it, and no signature breaks. If the census bucketed
    /// by the column rather than by the encoding, a single `UPDATE` would turn
    /// "none of these rows names an account" into "every row names root", with an
    /// `Intact` verdict beside it. Losing attribution is a gap; inventing it is a
    /// lie, and this is the test that keeps the lie unavailable.
    #[test]
    fn a_principal_written_into_an_encoding_that_does_not_sign_it_is_never_an_account() {
        let key = fixed_key();
        let mut rows = chain_of(
            &key,
            vec![
                ChainIdentity::LegacyV1,
                ChainIdentity::V2 {
                    caller_role: "dev",
                    event_tip: "",
                },
            ],
        );
        // The out-of-band write. Not signed by either encoding, so the chain is
        // expected to stay Intact: the signature cannot see this.
        rows[0].caller_principal = Some("uid:0".to_string());
        rows[1].caller_principal = Some("uid:0".to_string());

        let verification = verify_all(&key, &rows, &[]);
        assert_eq!(
            verification.chain,
            VerifyOutcome::Intact { rows_checked: 2 },
            "no signature covers that column on v1/v2, so tampering with it is \
             invisible to verification -- which is exactly why the census must \
             not believe it"
        );
        let census = verification.attribution.expect("rows were read");
        assert_eq!(
            census.named(),
            0,
            "an unsigned column must never be credited as an account"
        );
        assert_eq!(
            census.unattested(),
            2,
            "and it must be reported as unattested, because nothing in SysKnife \
             writes that column on those encodings"
        );
        assert_eq!(census.unnamed(), 2);
    }

    /// A principal column that is present but empty must not be tallied as an
    /// account. The schema allows `''` as well as `NULL`, and `identity()`
    /// already reads the two the same way, so the census has to agree with it.
    #[test]
    fn a_blank_principal_column_is_counted_as_naming_nobody() {
        let key = fixed_key();
        let mut content = sample_content(1, "tx-blank-census");
        content.identity = ChainIdentity::V3 {
            caller_role: "admin",
            event_tip: "",
            caller_principal: "",
        };
        let hash = key.chain_hash(&content, "");
        let row = row_for(&content, "", hash);
        assert_eq!(row.caller_principal.as_deref(), Some(""));

        let verification = verify_all(&key, &[row], &[]);
        let census = verification.attribution.expect("a row was read");
        assert_eq!(census.named(), 0);
        assert_eq!(census.not_recorded(), 1);
        assert_eq!(census.rows(), 1);
        assert!(
            matches!(verification.chain, VerifyOutcome::Broken { .. }),
            "and the row is still reported as broken once the walk reaches it, \
             so census and verdict agree"
        );
    }

    /// Values that look like a principal but name nobody. None of these can be
    /// written by the daemon (`CallerPrincipal::as_signed_str` always renders
    /// `scheme:value` with a non-empty value), so each one is evidence of an
    /// out-of-band write. Counting them as accounts would be this commit's own
    /// defect one level down: `none:overflow` in particular is a plausible future
    /// spelling of a *failure*, and crediting it as an account would invert its
    /// meaning.
    #[test]
    fn a_principal_this_binary_cannot_read_is_counted_as_unattested_not_as_an_account() {
        let key = fixed_key();
        for forged in [
            "garbage",
            "uid:",
            "none:overflow",
            // Whitespace is signed content like any other, so this row verifies
            // Intact. It still names nobody, and it belongs in the bucket that
            // asks for an investigation rather than the one that explains
            // pre-0.3.0 history: nothing in SysKnife writes it.
            "  ",
            "UID:1000",
            // A known scheme with a value the daemon could not have rendered.
            "uid:notanumber",
            "uid:1000:extra",
            "token:not-vsock",
        ] {
            let mut content = sample_content(1, "tx-forged");
            content.identity = ChainIdentity::V3 {
                caller_role: "admin",
                event_tip: "",
                caller_principal: forged,
            };
            let hash = key.chain_hash(&content, "");
            let row = row_for(&content, "", hash);
            let census = verify_all(&key, &[row], &[])
                .attribution
                .expect("a row was read");
            assert_eq!(
                census.named(),
                0,
                "{forged:?} names no account and must not be counted as one"
            );
            assert_eq!(
                census.unnamed(),
                1,
                "{forged:?} must be counted among the rows naming nobody"
            );
            assert_eq!(
                census.unattested(),
                1,
                "{forged:?} is signed content the daemon never writes, so it is a \
                 finding to investigate, not history to explain away"
            );
            assert_eq!(
                census.not_recorded(),
                0,
                "{forged:?} is present, so it must not be reported as a row that \
                 predates the column"
            );
        }
    }

    /// The case that made the single counter misleading: a database written
    /// entirely before the principal column existed reports zero attribution
    /// failures, which reads as "everything is attributed". Every row in it names
    /// nobody, so `unnamed` must account for all of them.
    #[test]
    fn a_chain_predating_the_principal_field_reports_no_row_as_attributed() {
        let key = fixed_key();
        let rows = chain_of(
            &key,
            vec![
                ChainIdentity::LegacyV1,
                ChainIdentity::V2 {
                    caller_role: "dev",
                    event_tip: "",
                },
            ],
        );

        let verification = verify_all(&key, &rows, &[]);
        assert_eq!(
            verification.chain,
            VerifyOutcome::Intact { rows_checked: 2 },
            "legacy rows must keep verifying; the census is not a verdict"
        );
        let census = verification.attribution.expect("rows were read");
        assert_eq!(census.attribution_failed(), 0);
        assert_eq!(census.named(), 0);
        assert_eq!(census.not_recorded(), 2);
        assert_eq!(census.unnamed(), 2);
    }

    /// The census spans every row read, while verification stops at the first
    /// break. That is deliberate, and it is also the reason the counts are claims
    /// rather than findings: on a broken chain the rows after the break were
    /// written by whoever broke it. `rows()` is what lets a reader see the gap
    /// between what was counted and what was checked.
    #[test]
    fn a_broken_chain_censuses_more_rows_than_it_verified() {
        let key = fixed_key();
        let mut rows = chain_of(
            &key,
            vec![
                ChainIdentity::V3 {
                    caller_role: "admin",
                    event_tip: "",
                    caller_principal: "uid:1000",
                },
                ChainIdentity::V3 {
                    caller_role: "admin",
                    event_tip: "",
                    caller_principal: "uid:1000",
                },
                ChainIdentity::V3 {
                    caller_role: "admin",
                    event_tip: "",
                    caller_principal: "uid:1000",
                },
            ],
        );
        rows[1].summary = "tampered".to_string();

        let verification = verify_all(&key, &rows, &[]);
        let rows_checked = match verification.chain {
            VerifyOutcome::Broken { rows_checked, .. } => rows_checked,
            ref other => panic!("expected a detected tamper, got {other:?}"),
        };
        let census = verification.attribution.expect("rows were read");
        assert_eq!(rows_checked, 1, "the walk stops at the first broken row");
        assert_eq!(
            census.rows(),
            3,
            "while the census still describes every row read"
        );
        assert!(
            census.rows() > rows_checked,
            "the report must be able to show that more was counted than checked"
        );
    }

    /// The auditor path takes the same census as the keyholder path. It is the
    /// one an external reviewer runs, so a census wired only into `verify_all`
    /// would leave exactly that audience with nothing.
    #[test]
    fn the_pubkey_only_path_takes_the_same_census() {
        let key = fixed_key();
        let unattributed = crate::auth::CallerPrincipal::Unattributed.as_signed_str();
        let rows = chain_of(
            &key,
            vec![
                ChainIdentity::V3 {
                    caller_role: "admin",
                    event_tip: "",
                    caller_principal: "uid:1000",
                },
                ChainIdentity::V3 {
                    caller_role: "observer",
                    event_tip: "",
                    caller_principal: &unattributed,
                },
            ],
        );

        let with_key = verify_all(&key, &rows, &[]).attribution;
        let with_pubkey = verify_all_with_pubkey(&key.verifying_key_hex(), &rows, &[]).attribution;
        assert_eq!(
            with_key, with_pubkey,
            "the auditor must see the same attribution numbers as the keyholder"
        );
        let census = with_pubkey.expect("rows were read");
        assert_eq!(census.named(), 1);
        assert_eq!(census.attribution_failed(), 1);
    }

    /// Attribution must not move the exit code. `Intact` is a statement about
    /// tampering, and `SECURITY.md` leans on that separation: a host where every
    /// connection failed attribution still has an untampered chain, and turning
    /// that into a non-zero exit would train operators to ignore the real signal.
    #[test]
    fn a_chain_that_names_nobody_still_exits_zero() {
        let key = fixed_key();
        let unattributed = crate::auth::CallerPrincipal::Unattributed.as_signed_str();
        let rows = chain_of(
            &key,
            vec![
                ChainIdentity::LegacyV1,
                ChainIdentity::V3 {
                    caller_role: "observer",
                    event_tip: "",
                    caller_principal: &unattributed,
                },
            ],
        );

        let verification = verify_all(&key, &rows, &[]);
        let census = verification.attribution.expect("rows were read");
        assert_eq!(census.unnamed(), 2, "not one row names an account");
        assert_eq!(
            verification.exit_code(),
            0,
            "yet nothing was tampered with, so the command must succeed"
        );
    }

    /// A row from a future encoding is "cannot verify", never "broken": an older
    /// binary reading a newer chain has found no tampering, only work it cannot
    /// reproduce. The message must say the supported range so the operator knows
    /// the fix is a newer build.
    #[test]
    fn a_future_encoding_reports_cannot_verify_with_the_supported_range() {
        let key = fixed_key();
        let content = sample_content(1, "tx1");
        let hash = key.chain_hash(&content, "");
        let mut row = row_for(&content, "", hash);
        row.chain_version = CHAIN_VERSION_CURRENT + 1;

        match verify_chain(&key, &[row]) {
            VerifyOutcome::CannotVerify { reason } => {
                assert!(
                    reason.contains(&format!("chain_version={}", CHAIN_VERSION_CURRENT + 1)),
                    "name the version found, got: {reason}"
                );
                assert!(
                    reason.contains(&CHAIN_VERSION_CURRENT.to_string()),
                    "and the newest version understood, got: {reason}"
                );
            }
            other => panic!("a future encoding must not be reported as tampering: {other:?}"),
        }
    }

    /// A row encoded exactly as the v0.2.16 binary would have encoded it: the
    /// content is synthetic, the hash is what that release's v2 encoder produced
    /// over it. No in-memory test can prove this property, because every other
    /// test in this module signs and verifies inside one process, so both halves
    /// move together whenever a constant changes.
    ///
    /// Concretely, this catches the aliasing hazard the `ChainIdentity` docs warn
    /// about: `identity()` dispatches stored `chain_version` values against
    /// `CHAIN_VERSION_CURRENT`, and the v2 encoder used to *sign* that same
    /// constant. Bump it for a new encoding and both the dispatch and the message
    /// shift, so every v2 row on disk stops verifying while the whole unit suite
    /// stays green. Only a golden vector notices.
    #[test]
    fn a_row_written_by_the_previous_release_still_verifies() {
        const GOLDEN_V2_CHAIN_HASH: &str = "ba12cbe49a149387898bc30f1e8d409effa025ab8e440e6e72bedf060afc831e45d9be264d6b18b7e0ef2f2b3584dbc6953b535546cecbbdc3d7ac666cae4d0a";

        let key = fixed_key();
        let row = ChainRow {
            seq: 7,
            key_id: CURRENT_KEY_ID.to_string(),
            transaction_id: "tx-golden".to_string(),
            request_id: "req-golden".to_string(),
            request_hash: "hash-golden".to_string(),
            action_name: "AptInstall".to_string(),
            risk_level: RiskLevel::Medium,
            summary: "install ripgrep".to_string(),
            approval_id: Some("appr-golden".to_string()),
            warnings_json: "[]".to_string(),
            created_at: "2026-07-29T00:00:00Z".to_string(),
            prev_chain_hash: String::new(),
            chain_hash: GOLDEN_V2_CHAIN_HASH.to_string(),
            chain_version: 2,
            caller_role: Some("admin".to_string()),
            event_tip: Some("eventtip-golden".to_string()),
            caller_principal: None,
        };

        assert_eq!(
            verify_chain(&key, std::slice::from_ref(&row)),
            VerifyOutcome::Intact { rows_checked: 1 },
            "a v2 row on disk must verify under this binary; if this fails, the v2 \
             encoding or its version dispatch changed and existing audit logs are unreadable"
        );

        // Without this half the frozen constant is decorative: a build that
        // skipped signature checking entirely would still pass the assertion
        // above. Flipping one nibble must be rejected.
        let mut tampered = row;
        let flipped = match GOLDEN_V2_CHAIN_HASH.strip_prefix('b') {
            Some(rest) => format!("a{rest}"),
            None => format!("b{}", &GOLDEN_V2_CHAIN_HASH[1..]),
        };
        tampered.chain_hash = flipped;
        assert!(
            matches!(
                verify_chain(&key, &[tampered]),
                VerifyOutcome::Broken { .. }
            ),
            "a golden row with one nibble changed must not verify"
        );
    }

    /// The v1 encoding is still claimed verifiable, and until now was protected
    /// only by tests that sign and verify in one process. Frozen here for the
    /// same reason as v2.
    #[test]
    fn a_legacy_v1_row_on_disk_still_verifies() {
        const GOLDEN_V1_CHAIN_HASH: &str = "ce8b47c15414e989e099303b826fcd9985360b794220cefbbf9689d25f31fe173283687feb6d1dd265ae5aca94c8bcfb87ce33ba8c954fafdad18a59cd97c702";

        let row = ChainRow {
            chain_version: 1,
            caller_role: None,
            event_tip: None,
            caller_principal: None,
            chain_hash: GOLDEN_V1_CHAIN_HASH.to_string(),
            ..golden_row_shape()
        };
        assert_eq!(
            verify_chain(&fixed_key(), &[row]),
            VerifyOutcome::Intact { rows_checked: 1 }
        );
    }

    /// And v3, frozen now while the encoder that produces it is the one under
    /// review. When v4 arrives, v3 rows will be in exactly the position v2 rows
    /// were in before this change, and this is the test that will notice.
    #[test]
    fn a_v3_row_on_disk_still_verifies() {
        const GOLDEN_V3_CHAIN_HASH: &str = "3c0d05f6ccaf9e65ccb796d4ffe96eb31a2ea67e446217c5234af916dc959d0f2c0ee3d3e5b525aece791ee7d6507efb98dcdd79f0d74dde4273859aa9627d08";

        let row = ChainRow {
            chain_version: 3,
            caller_role: Some("admin".to_string()),
            event_tip: Some("eventtip-golden".to_string()),
            caller_principal: Some("uid:1000".to_string()),
            chain_hash: GOLDEN_V3_CHAIN_HASH.to_string(),
            ..golden_row_shape()
        };
        assert_eq!(
            verify_chain(&fixed_key(), &[row]),
            VerifyOutcome::Intact { rows_checked: 1 }
        );
    }

    /// And v4, frozen while the encoder that produces it is the one under
    /// review (#268). v4 signs the same field set as v3; what changed is that
    /// the `request_hash` it commits to is an HMAC keyed by the audit key
    /// rather than an unsalted SHA-256. When v5 arrives, this is the test that
    /// notices if the v4 encoding moved.
    ///
    /// This is also the migration negative case the issue asked for: rows
    /// written under every older `chain_version` still verify under this
    /// binary (the v1, v2 and v3 goldens above), so the bump does not
    /// silently invalidate any existing trail.
    #[test]
    fn a_v4_row_on_disk_still_verifies() {
        const GOLDEN_V4_CHAIN_HASH: &str = "8d82aac6c21c8224613e1a69f6a2a4c3298dd5d601bda9b1d997daf0bf552db499cbf5243397464c1add52e2f0a41c5e4ec5c788c9e84b4917ee33b3d496e10f";

        let row = ChainRow {
            chain_version: 4,
            caller_role: Some("admin".to_string()),
            event_tip: Some("eventtip-golden".to_string()),
            caller_principal: Some("uid:1000".to_string()),
            chain_hash: GOLDEN_V4_CHAIN_HASH.to_string(),
            ..golden_row_shape()
        };
        assert_eq!(
            verify_chain(&fixed_key(), std::slice::from_ref(&row)),
            VerifyOutcome::Intact { rows_checked: 1 },
            "a v4 row on disk must verify under this binary; if this fails, the v4 \
             encoding or its version dispatch changed and audit logs written by \
             this release become unreadable"
        );

        // As in the v2 golden: the frozen constant is only load-bearing if a
        // flip is rejected.
        let mut tampered = row.clone();
        tampered.chain_hash = format!(
            "{}{}",
            &GOLDEN_V4_CHAIN_HASH[1..],
            &GOLDEN_V4_CHAIN_HASH[..1]
        );
        assert!(
            matches!(
                verify_chain(&fixed_key(), &[tampered]),
                VerifyOutcome::Broken { .. }
            ),
            "a rotated golden hash must not verify"
        );

        // And the version field itself is pinned: relabelling the frozen v4
        // row as v3 makes verification re-encode it under the v3 rule, so the
        // stored signature no longer matches. Without this, the tag that
        // tells the two request_hash schemes apart would be free to move.
        let mut relabelled = row;
        relabelled.chain_version = 3;
        assert!(
            matches!(
                verify_chain(&fixed_key(), &[relabelled]),
                VerifyOutcome::Broken { .. }
            ),
            "a v4 row relabelled as v3 must not verify; the version field \
             must be inside the signed bytes"
        );
    }

    /// The v4 encoding must not alias v3: same fields, different
    /// `chain_version` tag, different signed bytes. Without this, a v4 row
    /// could be relabelled v3 (or vice versa) and still verify.
    #[test]
    fn v3_and_v4_encodings_do_not_alias() {
        let key = fixed_key();
        let mut v3 = golden_content_shape();
        v3.identity = ChainIdentity::V3 {
            caller_role: "admin",
            event_tip: "eventtip-golden",
            caller_principal: "uid:1000",
        };
        let mut v4 = golden_content_shape();
        v4.identity = ChainIdentity::V4 {
            caller_role: "admin",
            event_tip: "eventtip-golden",
            caller_principal: "uid:1000",
        };
        assert_ne!(
            key.chain_hash(&v3, ""),
            key.chain_hash(&v4, ""),
            "v3 and v4 sign the same fields, so only the chain_version tag \
             separates them; if these collide, relabelling a row across the \
             boundary is undetectable"
        );
    }

    // ── request_hash HMAC (#268) ─────────────────────────────────────────

    /// The column an export publishes must no longer be the unsalted hash it
    /// used to be. Same framing, same key material lineage — different value,
    /// because a key that never leaves the host now goes into it.
    #[test]
    fn request_hash_is_not_the_unsigned_sha256() {
        let rhk = fixed_key().request_hash_key();
        // Exactly the low-entropy shape from the issue: SSID broadcast,
        // passphrase the only unknown.
        let action = "ConfigureWifi";
        let canonical = r#"{"password":"hunter2","ssid":"CoffeeShop"}"#;

        let mac = rhk.request_hash(action, canonical);

        let mut hasher = Sha256::new();
        hasher.update(action.as_bytes());
        hasher.update(b"\x00");
        hasher.update(canonical.as_bytes());
        let legacy = hex::encode(hasher.finalize());

        assert_eq!(mac.len(), 64, "the column width must not move");
        assert_ne!(
            mac, legacy,
            "request_hash is still the unsalted SHA-256; an exported row is \
             still offline-crackable"
        );
    }

    /// The HMAC is deterministic within a key and bound to the key: a
    /// different audit key must produce a different value for the same
    /// request, which is what stops an export from being verifiable without
    /// this host's key.
    #[test]
    fn request_hash_is_deterministic_and_key_bound() {
        let k1 = AuditKey::from_bytes(vec![0x01; 32]).request_hash_key();
        let k2 = AuditKey::from_bytes(vec![0x02; 32]).request_hash_key();
        assert_eq!(
            k1.request_hash("Op", "{}"),
            k1.request_hash("Op", "{}"),
            "preview and execute must agree on the hash"
        );
        assert_ne!(
            k1.request_hash("Op", "{}"),
            k2.request_hash("Op", "{}"),
            "the hash must not be computable without this key"
        );
        assert_ne!(
            k1.request_hash("OpA", "{}"),
            k1.request_hash("OpB", "{}"),
            "the action name is part of the message"
        );
    }

    /// Frozen HMAC output. The derivation (HKDF-SHA256 over the audit key
    /// material, `REQUEST_HASH_DOMAIN` info) and the message framing
    /// (`action || 0x00 || canonical`) are both now wire contracts: the
    /// daemon re-hashes at execute time and compares against the stored
    /// column, so a silent change in either would strand every pending
    /// approval across an upgrade.
    #[test]
    fn request_hash_golden_vector() {
        const GOLDEN_REQUEST_HASH: &str =
            "4f6bde0da85486323247e531482825059ddca0bd621997005f5d45dabeadcbf4";
        let rhk = fixed_key().request_hash_key();
        assert_eq!(
            rhk.request_hash("UpdateSystem", "{}"),
            GOLDEN_REQUEST_HASH,
            "the request_hash derivation changed; approvals pending across \
             the upgrade would fail the execute-time binding check"
        );
    }

    /// The derived HMAC key must differ from the raw key material it came
    /// from: reusing the Ed25519 seed as an HMAC key would tie the two
    /// schemes together cryptographically, and a domain-separated derivation
    /// is what lets them rotate and reason independently.
    #[test]
    fn request_hash_key_is_derived_not_the_signing_seed() {
        let seed = vec![0x42u8; 32];
        let rhk = AuditKey::from_bytes(seed.clone()).request_hash_key();
        // A key equal to its own seed would make the HKDF step decorative;
        // check the observable consequence instead — the HMAC under the
        // derived key must not equal the HMAC under the raw seed.
        let mut raw = Hmac::<Sha256>::new_from_slice(&seed).expect("HMAC accepts any key length");
        raw.update(b"UpdateSystem");
        raw.update(b"\x00");
        raw.update(b"{}");
        let raw_mac = hex::encode(raw.finalize().into_bytes());
        assert_ne!(
            rhk.request_hash("UpdateSystem", "{}"),
            raw_mac,
            "the HMAC key is the raw seed; the derivation is not happening"
        );
    }

    /// The golden rows above all have an empty `prev_chain_hash`, an approval id,
    /// and content with no bytes the escape table touches. This one has the
    /// opposite of each: a non-empty predecessor, no approval id, and a summary
    /// carrying a backslash, `0x1F`, `0x1E`, and a NUL. A refactor of the escape
    /// table or of the `approval_id: None` mapping changes this hash and nothing
    /// else in the suite.
    #[test]
    fn the_escape_table_and_absent_approval_encoding_are_frozen() {
        const GOLDEN_V2_AWKWARD_CHAIN_HASH: &str = "e6face6fe2346fc0f6c5c1e5845255579c8f08738406b88b0a1f6dbdf8ff85090a4b80d95bd0927ef54b0a2c4810d52ebb4bbf76cb68c865a7748df26442aa05";

        let key = fixed_key();
        let content = ChainContent {
            seq: 8,
            approval_id: None,
            summary: "back\\slash and \x1funit and \x1erecord and nul\0byte",
            identity: ChainIdentity::V2 {
                caller_role: "dev",
                event_tip: "",
            },
            ..golden_content_shape()
        };
        assert_eq!(
            key.chain_hash(&content, "ba12cbe4"),
            GOLDEN_V2_AWKWARD_CHAIN_HASH,
            "the canonical encoding of escapes, an absent approval id, or a \
             non-empty prev_chain_hash changed"
        );
    }

    /// Shared literal content for the golden vectors. Spelled out rather than
    /// derived from `sample_content` so a future edit to that helper cannot move
    /// what the frozen hashes describe.
    fn golden_content_shape() -> ChainContent<'static> {
        ChainContent {
            seq: 7,
            key_id: CURRENT_KEY_ID,
            transaction_id: "tx-golden",
            request_id: "req-golden",
            request_hash: "hash-golden",
            action_name: "AptInstall",
            risk_level: RiskLevel::Medium,
            summary: "install ripgrep",
            approval_id: Some("appr-golden"),
            warnings_json: "[]",
            created_at: "2026-07-29T00:00:00Z",
            identity: ChainIdentity::LegacyV1,
        }
    }

    /// The stored-row twin of `golden_content_shape`.
    fn golden_row_shape() -> ChainRow {
        ChainRow {
            seq: 7,
            key_id: CURRENT_KEY_ID.to_string(),
            transaction_id: "tx-golden".to_string(),
            request_id: "req-golden".to_string(),
            request_hash: "hash-golden".to_string(),
            action_name: "AptInstall".to_string(),
            risk_level: RiskLevel::Medium,
            summary: "install ripgrep".to_string(),
            approval_id: Some("appr-golden".to_string()),
            warnings_json: "[]".to_string(),
            created_at: "2026-07-29T00:00:00Z".to_string(),
            prev_chain_hash: String::new(),
            chain_hash: String::new(),
            chain_version: 1,
            caller_role: None,
            event_tip: None,
            caller_principal: None,
        }
    }

    #[test]
    fn a_chain_that_spans_the_migration_verifies_end_to_end() {
        // The realistic upgrade shape: old rows, then new rows appended by the
        // upgraded daemon, in one chain.
        let key = fixed_key();
        let mut rows = Vec::new();
        let mut prev = String::new();
        for (i, identity) in [
            ChainIdentity::LegacyV1,
            ChainIdentity::LegacyV1,
            ChainIdentity::V2 {
                caller_role: "Dev",
                event_tip: "",
            },
            ChainIdentity::V2 {
                caller_role: "Boot",
                event_tip: "",
            },
        ]
        .into_iter()
        .enumerate()
        {
            let txid = format!("tx{i}");
            let mut content = sample_content((i + 1) as u64, &txid);
            content.identity = identity;
            let hash = key.chain_hash(&content, &prev);
            rows.push(row_for(&content, &prev, hash.clone()));
            prev = hash;
        }
        assert_eq!(
            verify_chain(&key, &rows),
            VerifyOutcome::Intact { rows_checked: 4 }
        );
    }

    #[test]
    fn downgrading_a_v2_row_to_hide_the_caller_role_breaks_it() {
        // The attack the version column might invite: relabel a v2 row as
        // legacy and drop the identity columns, so verification re-encodes it
        // without caller_role. The stored signature was made over the v2
        // message, so it cannot verify against the shorter one.
        let key = fixed_key();
        let mut rows = build_chain(&key, 2);
        rows[1].chain_version = CHAIN_VERSION_LEGACY;
        rows[1].caller_role = None;
        rows[1].event_tip = None;
        match verify_chain(&key, &rows) {
            VerifyOutcome::Broken {
                first_broken_seq, ..
            } => assert_eq!(first_broken_seq, 2),
            other => panic!("expected Broken, got {other:?}"),
        }
    }

    #[test]
    fn a_v2_row_with_a_nulled_caller_role_is_broken_not_merely_unverifiable() {
        // Nulling the column while leaving chain_version=2 is a
        // self-contradictory row, not an infrastructure problem. It must map
        // to exit code 1 (tamper detected), never 2 (could not check) — a CI
        // gate that treats 2 as "skip" would otherwise wave it through.
        let key = fixed_key();
        let mut rows = build_chain(&key, 1);
        rows[0].caller_role = None;
        let outcome = verify_chain(&key, &rows);
        assert!(matches!(outcome, VerifyOutcome::Broken { .. }));
        assert_eq!(outcome_to_exit_code(&outcome), 1);
    }

    #[test]
    fn a_chain_version_this_binary_does_not_know_is_cannot_verify() {
        // An older binary reading a newer chain genuinely cannot reproduce the
        // message. That is exit 2, distinct from a detected break.
        let key = fixed_key();
        let mut rows = build_chain(&key, 1);
        rows[0].chain_version = CHAIN_VERSION_CURRENT + 1;
        let outcome = verify_chain(&key, &rows);
        assert!(matches!(outcome, VerifyOutcome::CannotVerify { .. }));
        assert_eq!(outcome_to_exit_code(&outcome), 2);
    }

    // ── an unverifiable row does not end the walk ─────────────────────────
    //
    // Editing one `chain_version` or `key_id` column used to stop the walk at
    // that row with `CannotVerify`, so every forged or deleted row after it
    // went unseen and `audit verify` exited 2, "could not check".

    fn expect_broken_at(outcome: VerifyOutcome, seq: u64) {
        match outcome {
            VerifyOutcome::Broken {
                first_broken_seq, ..
            } => assert_eq!(first_broken_seq, seq),
            other => panic!("expected Broken at seq={seq}, got {other:?}"),
        }
    }

    #[test]
    fn an_unknown_version_row_does_not_hide_a_forgery_after_it() {
        let key = fixed_key();
        let mut rows = build_chain(&key, 4);
        rows[1].chain_version = CHAIN_VERSION_CURRENT + 1;
        rows[3].summary = "FORGED".to_string();
        expect_broken_at(verify_chain(&key, &rows), 4);
        expect_broken_at(verify_chain_with_pubkey(&key.verifying_key_hex(), &rows), 4);
    }

    #[test]
    fn a_row_deleted_after_an_unknown_version_row_breaks_the_link() {
        let key = fixed_key();
        let mut rows = build_chain(&key, 4);
        rows[1].chain_version = CHAIN_VERSION_CURRENT + 1;
        // Seq 3 links to the unverifiable row's hash; removing it leaves seq 4
        // pointing at a predecessor that is no longer there.
        rows.remove(2);
        expect_broken_at(verify_chain(&key, &rows), 4);
    }

    #[test]
    fn an_unknown_version_row_alone_is_still_cannot_verify() {
        let key = fixed_key();
        let mut rows = build_chain(&key, 4);
        rows[1].chain_version = CHAIN_VERSION_CURRENT + 1;
        match verify_chain(&key, &rows) {
            VerifyOutcome::CannotVerify { reason } => {
                assert!(
                    reason.contains("seq=2"),
                    "name the row that could not be checked: {reason}"
                );
                assert!(
                    reason.contains("3 other row(s) verified"),
                    "say the rest of the chain was walked: {reason}"
                );
            }
            other => panic!("nothing here is provably broken: {other:?}"),
        }
    }

    #[test]
    fn a_key_id_mismatch_does_not_hide_a_forgery_after_it() {
        let key = fixed_key();
        let mut rows = build_chain(&key, 3);
        rows[0].key_id = "v99".to_string();
        rows[2].summary = "FORGED".to_string();
        expect_broken_at(verify_chain(&key, &rows), 3);
    }

    /// One key epoch exists today, so a row carrying another `key_id` that the
    /// loaded key nevertheless signed is authentic: `key_id` is inside the
    /// signed message, and only the private key could have produced it.
    #[test]
    fn a_foreign_key_id_the_loaded_key_signed_verifies() {
        let key = fixed_key();
        let mut content = sample_content(1, "tx0");
        content.key_id = "v0";
        let hash = key.chain_hash(&content, "");
        let row = row_for(&content, "", hash);
        assert_eq!(
            verify_chain(&key, &[row]),
            VerifyOutcome::Intact { rows_checked: 1 }
        );
    }

    #[test]
    fn an_unknown_event_version_does_not_hide_a_forged_event_after_it() {
        let key = fixed_key();
        let mut rows = build_event_chain(
            &key,
            &[
                AuditEventKind::ApprovalGranted,
                AuditEventKind::ApprovalConsumed,
                AuditEventKind::StatusSucceeded,
            ],
        );
        rows[0].chain_version = EVENT_VERSION_CURRENT + 1;
        rows[2].kind = AuditEventKind::StatusCanceled.as_str().to_string();
        expect_broken_at(verify_event_chain(&key, &rows), 3);
        expect_broken_at(
            verify_event_chain_with_pubkey(&key.verifying_key_hex(), &rows),
            3,
        );
    }

    #[test]
    fn an_event_key_id_mismatch_does_not_hide_a_forged_event_after_it() {
        let key = fixed_key();
        let mut rows = build_event_chain(
            &key,
            &[
                AuditEventKind::ApprovalGranted,
                AuditEventKind::ApprovalConsumed,
                AuditEventKind::StatusSucceeded,
            ],
        );
        rows[0].key_id = "v99".to_string();
        rows[2].kind = AuditEventKind::StatusCanceled.as_str().to_string();
        expect_broken_at(verify_event_chain(&key, &rows), 3);
    }

    #[test]
    fn an_unknown_event_version_alone_is_still_cannot_verify() {
        let key = fixed_key();
        let mut rows = build_event_chain(
            &key,
            &[
                AuditEventKind::ApprovalGranted,
                AuditEventKind::ApprovalConsumed,
            ],
        );
        rows[0].chain_version = EVENT_VERSION_CURRENT + 1;
        let outcome = verify_event_chain(&key, &rows);
        assert!(
            matches!(outcome, VerifyOutcome::CannotVerify { .. }),
            "{outcome:?}"
        );
    }

    // ── approval-event chain ──────────────────────────────────────────────

    fn event_content<'a>(seq: u64, kind: AuditEventKind, txid: &'a str) -> EventContent<'a> {
        EventContent {
            seq,
            key_id: CURRENT_KEY_ID,
            kind,
            transaction_id: txid,
            receipt_digest: "digest-abc",
            created_at: "2026-04-24T12:00:00Z",
            // The pre-existing event-chain tests verify the legacy six-field
            // encoding every historical row was signed under. The V2 encoding
            // (with a principal) has its own tests below.
            identity: EventIdentity::LegacyV1,
        }
    }

    fn build_event_chain(key: &AuditKey, kinds: &[AuditEventKind]) -> Vec<EventRow> {
        let mut rows = Vec::with_capacity(kinds.len());
        let mut prev = String::new();
        for (i, kind) in kinds.iter().enumerate() {
            let seq = (i + 1) as u64;
            let txid = format!("tx{i}");
            let content = event_content(seq, *kind, &txid);
            let hash = key.event_hash(&content, &prev);
            rows.push(EventRow {
                seq,
                key_id: content.key_id.to_string(),
                kind: content.kind.as_str().to_string(),
                transaction_id: content.transaction_id.to_string(),
                receipt_digest: content.receipt_digest.to_string(),
                created_at: content.created_at.to_string(),
                prev_chain_hash: prev.clone(),
                chain_hash: hash.clone(),
                chain_version: content.identity.version(),
                caller_principal: match content.identity {
                    EventIdentity::V2 { caller_principal } => Some(caller_principal.to_string()),
                    EventIdentity::LegacyV1 => None,
                },
            });
            prev = hash;
        }
        rows
    }

    /// Build one signed event row under an explicit identity, linked to `prev`.
    /// The storage layer derives `chain_version`/`caller_principal` from the
    /// same `identity` that was signed, so a row built here is byte-for-byte
    /// what `append_event` would persist for that encoding.
    #[allow(clippy::too_many_arguments)]
    fn event_row(
        key: &AuditKey,
        seq: u64,
        kind: AuditEventKind,
        txid: &str,
        receipt_digest: &str,
        created_at: &str,
        identity: EventIdentity<'_>,
        prev: &str,
    ) -> EventRow {
        let content = EventContent {
            seq,
            key_id: CURRENT_KEY_ID,
            kind,
            transaction_id: txid,
            receipt_digest,
            created_at,
            identity,
        };
        let hash = key.event_hash(&content, prev);
        EventRow {
            seq,
            key_id: CURRENT_KEY_ID.to_string(),
            kind: kind.as_str().to_string(),
            transaction_id: txid.to_string(),
            receipt_digest: receipt_digest.to_string(),
            created_at: created_at.to_string(),
            prev_chain_hash: prev.to_string(),
            chain_hash: hash,
            chain_version: identity.version(),
            caller_principal: match identity {
                EventIdentity::V2 { caller_principal } => Some(caller_principal.to_string()),
                EventIdentity::LegacyV1 => None,
            },
        }
    }

    #[test]
    fn a_legacy_event_row_signed_by_the_previous_release_still_verifies() {
        // Committed golden vector for the six-field LegacyV1 encoding (#249).
        //
        // The hash below is a literal, NOT recomputed from `event_hash`. That
        // is the whole point: if anyone edits the legacy encoding — reorders
        // the six fields, changes a tag, folds in a new field — re-encoding
        // the same row produces a different signature and this assertion
        // fails, even though the in-process sign/verify round-trip would stay
        // green because both sides moved together. The fixed key (`vec![0x42;
        // 32]`) and every field value are spelled out so the message is fully
        // reproducible by an auditor.
        let key = fixed_key();
        let row = EventRow {
            seq: 1,
            key_id: CURRENT_KEY_ID.to_string(),
            kind: AuditEventKind::ApprovalGranted.as_str().to_string(),
            transaction_id: "tx-fixture-legacy".to_string(),
            receipt_digest: "digest-fixture-legacy".to_string(),
            created_at: "2026-08-18T09:00:00.000Z".to_string(),
            prev_chain_hash: String::new(),
            chain_hash: "1b7c2b864c13c8c2da5436b4a3d0d10ec37c129e97a4525228110c574fccf32b\
                          d1a22001acb555faa016f6c50f26d5c783b447fbf866f8ff689ebec2fc7c340a"
                .to_string(),
            chain_version: EVENT_VERSION_LEGACY,
            caller_principal: None,
        };
        assert_eq!(
            verify_event_chain(&key, &[row]),
            VerifyOutcome::Intact { rows_checked: 1 },
            "the committed legacy event signature must still verify"
        );
    }

    #[test]
    fn a_v2_event_signs_and_verifies_with_the_acting_account() {
        let key = fixed_key();
        let row = event_row(
            &key,
            1,
            AuditEventKind::ApprovalGranted,
            "tx1",
            "digest1",
            "2026-08-18T09:00:00.000Z",
            EventIdentity::V2 {
                caller_principal: "uid:1000",
            },
            "",
        );
        assert_eq!(row.chain_version, EVENT_VERSION_V2);
        assert_eq!(row.caller_principal.as_deref(), Some("uid:1000"));
        assert_eq!(
            verify_event_chain(&key, &[row]),
            VerifyOutcome::Intact { rows_checked: 1 }
        );
    }

    #[test]
    fn a_grant_and_a_consume_by_different_accounts_are_distinguishable() {
        // The acceptance criterion: the chain must name who granted and who
        // consumed, so two accounts leave two different signed records. Both
        // rows verify; the principals differ and are read back from the rows,
        // not inferred from any authorization rule.
        let key = fixed_key();
        let grant = event_row(
            &key,
            1,
            AuditEventKind::ApprovalGranted,
            "tx1",
            "digest1",
            "2026-08-18T09:00:00.000Z",
            EventIdentity::V2 {
                caller_principal: "uid:1000",
            },
            "",
        );
        let consume = event_row(
            &key,
            2,
            AuditEventKind::ApprovalConsumed,
            "tx1",
            "digest1",
            "2026-08-18T09:05:00.000Z",
            EventIdentity::V2 {
                caller_principal: "uid:1001",
            },
            &grant.chain_hash,
        );
        assert_eq!(
            verify_event_chain(&key, &[grant.clone(), consume.clone()]),
            VerifyOutcome::Intact { rows_checked: 2 }
        );
        assert_eq!(grant.caller_principal.as_deref(), Some("uid:1000"));
        assert_eq!(consume.caller_principal.as_deref(), Some("uid:1001"));
        assert_ne!(
            grant.caller_principal, consume.caller_principal,
            "grant and consume by different uids must not collapse to one record"
        );
    }

    #[test]
    fn editing_a_stored_event_principal_reports_broken() {
        // Acceptance: tampering the stored `caller_principal` on an event row
        // must be detected. The signature covers the principal, so changing
        // the column without re-signing breaks verification.
        let key = fixed_key();
        let mut row = event_row(
            &key,
            1,
            AuditEventKind::ApprovalGranted,
            "tx1",
            "digest1",
            "2026-08-18T09:00:00.000Z",
            EventIdentity::V2 {
                caller_principal: "uid:1000",
            },
            "",
        );
        assert_eq!(
            verify_event_chain(&key, &[row.clone()]),
            VerifyOutcome::Intact { rows_checked: 1 }
        );
        row.caller_principal = Some("uid:9999".to_string());
        assert!(
            matches!(
                verify_event_chain(&key, &[row]),
                VerifyOutcome::Broken { .. }
            ),
            "an edited principal must not still verify"
        );
    }

    #[test]
    fn downgrading_a_v2_event_to_legacy_reports_broken() {
        // A downgrade is not a hiding place: rewriting a V2 row as LegacyV1 to
        // erase the principal makes verification re-encode it without the
        // identity fields, so the stored V2 signature no longer matches.
        let key = fixed_key();
        let mut row = event_row(
            &key,
            1,
            AuditEventKind::ApprovalGranted,
            "tx1",
            "digest1",
            "2026-08-18T09:00:00.000Z",
            EventIdentity::V2 {
                caller_principal: "uid:1000",
            },
            "",
        );
        row.chain_version = EVENT_VERSION_LEGACY;
        row.caller_principal = None;
        assert!(matches!(
            verify_event_chain(&key, &[row]),
            VerifyOutcome::Broken { .. }
        ));
    }

    #[test]
    fn a_v2_event_naming_nobody_is_broken_not_accepted() {
        // A blank or absent principal on a V2 row is a detected break, mirroring
        // the transaction chain: a row that claims an identity encoding but
        // names no account must not pass for one that does.
        let key = fixed_key();
        let mut blank = event_row(
            &key,
            1,
            AuditEventKind::ApprovalGranted,
            "tx1",
            "digest1",
            "2026-08-18T09:00:00.000Z",
            EventIdentity::V2 {
                caller_principal: "uid:1000",
            },
            "",
        );
        blank.caller_principal = Some(String::new());
        assert!(
            matches!(
                verify_event_chain(&key, &[blank]),
                VerifyOutcome::Broken { .. }
            ),
            "a blank principal on a v2 row must be broken"
        );

        let mut absent = event_row(
            &key,
            1,
            AuditEventKind::ApprovalGranted,
            "tx1",
            "digest1",
            "2026-08-18T09:00:00.000Z",
            EventIdentity::V2 {
                caller_principal: "uid:1000",
            },
            "",
        );
        absent.caller_principal = None;
        assert!(matches!(
            verify_event_chain(&key, &[absent]),
            VerifyOutcome::Broken { .. }
        ));
    }

    #[test]
    fn an_unknown_event_version_cannot_verify_rather_than_breaking() {
        // An event row written by a NEWER binary declares a chain_version this
        // build cannot reproduce. That is genuinely unverifiable (exit 2), not
        // a detected tamper — the same split the transaction chain draws.
        let key = fixed_key();
        let mut row = event_row(
            &key,
            1,
            AuditEventKind::ApprovalGranted,
            "tx1",
            "digest1",
            "2026-08-18T09:00:00.000Z",
            EventIdentity::V2 {
                caller_principal: "uid:1000",
            },
            "",
        );
        row.chain_version = EVENT_VERSION_CURRENT + 1;
        let outcome = verify_event_chain(&key, &[row]);
        assert!(matches!(outcome, VerifyOutcome::CannotVerify { .. }));
        assert_eq!(outcome_to_exit_code(&outcome), 2);
    }

    #[test]
    fn a_mixed_legacy_and_v2_event_chain_verifies() {
        // `sysknife audit verify` must stay correct over a chain that spans the
        // migration: historical rows on the six-field encoding, new rows with a
        // principal, linked head to tail. This is the on-disk shape every host
        // that upgrades will have.
        let key = fixed_key();
        let legacy = event_row(
            &key,
            1,
            AuditEventKind::ApprovalGranted,
            "tx-old",
            "digest-old",
            "2026-08-18T09:00:00.000Z",
            EventIdentity::LegacyV1,
            "",
        );
        let v2 = event_row(
            &key,
            2,
            AuditEventKind::ApprovalGranted,
            "tx-new",
            "digest-new",
            "2026-09-01T09:00:00.000Z",
            EventIdentity::V2 {
                caller_principal: "uid:1000",
            },
            &legacy.chain_hash,
        );
        assert_eq!(legacy.chain_version, EVENT_VERSION_LEGACY);
        assert_eq!(v2.chain_version, EVENT_VERSION_V2);
        assert_eq!(
            verify_event_chain(&key, &[legacy, v2]),
            VerifyOutcome::Intact { rows_checked: 2 }
        );
    }

    #[test]
    fn event_kind_spellings_are_stable() {
        // These strings are inside the signed message. Renaming one silently
        // invalidates every event already written.
        assert_eq!(AuditEventKind::ApprovalGranted.as_str(), "approval_granted");
        assert_eq!(
            AuditEventKind::ApprovalConsumed.as_str(),
            "approval_consumed"
        );
        assert_eq!(AuditEventKind::ApprovalRevoked.as_str(), "approval_revoked");
    }

    #[test]
    fn intact_event_chain_verifies() {
        let key = fixed_key();
        let rows = build_event_chain(
            &key,
            &[
                AuditEventKind::ApprovalGranted,
                AuditEventKind::ApprovalConsumed,
            ],
        );
        assert_eq!(
            verify_event_chain(&key, &rows),
            VerifyOutcome::Intact { rows_checked: 2 }
        );
    }

    #[test]
    fn deleting_an_approval_event_from_the_middle_breaks_the_event_chain() {
        // The finding this chain exists for: before it, deleting the record
        // that an approval happened left `audit verify` reporting Intact.
        let key = fixed_key();
        let mut rows = build_event_chain(
            &key,
            &[
                AuditEventKind::ApprovalGranted,
                AuditEventKind::ApprovalConsumed,
                AuditEventKind::ApprovalRevoked,
            ],
        );
        rows.remove(1);
        match verify_event_chain(&key, &rows) {
            VerifyOutcome::Broken {
                first_broken_seq, ..
            } => assert_eq!(first_broken_seq, 3),
            other => panic!("expected Broken, got {other:?}"),
        }
    }

    #[test]
    fn relabelling_a_revocation_as_a_grant_breaks_the_event_chain() {
        let key = fixed_key();
        let mut rows = build_event_chain(&key, &[AuditEventKind::ApprovalRevoked]);
        rows[0].kind = AuditEventKind::ApprovalGranted.as_str().to_string();
        assert!(matches!(
            verify_event_chain(&key, &rows),
            VerifyOutcome::Broken { .. }
        ));
    }

    #[test]
    fn an_unrecognised_event_kind_is_a_break_not_a_panic() {
        let key = fixed_key();
        let mut rows = build_event_chain(&key, &[AuditEventKind::ApprovalGranted]);
        rows[0].kind = "approval_unicorned".to_string();
        assert!(matches!(
            verify_event_chain(&key, &rows),
            VerifyOutcome::Broken { .. }
        ));
    }

    #[test]
    fn a_row_signature_cannot_be_replayed_as_an_event_signature() {
        // Domain separation, checked functionally rather than by comparing the
        // tag constants: the tags test proves the bytes differ, this proves the
        // difference actually reaches the verifier.
        let key = fixed_key();
        let content = event_content(1, AuditEventKind::ApprovalGranted, "tx0");
        let event_sig = key.event_hash(&content, "");
        let row_sig = key.chain_hash(&sample_content(1, "tx0"), "");
        assert_ne!(event_sig, row_sig);

        let mut rows = build_event_chain(&key, &[AuditEventKind::ApprovalGranted]);
        rows[0].chain_hash = row_sig;
        assert!(matches!(
            verify_event_chain(&key, &rows),
            VerifyOutcome::Broken { .. }
        ));
    }

    // ── cross-chain binding ───────────────────────────────────────────────

    #[test]
    fn deleting_the_last_approval_event_is_caught_by_the_transaction_binding() {
        // Truncating the *tail* of the event chain leaves a self-consistent
        // event chain — the walk alone cannot see it. It is caught because a
        // later transaction row signed the tip that no longer exists, and the
        // transaction chain is what checkpoints anchor.
        let key = fixed_key();
        let events = build_event_chain(
            &key,
            &[
                AuditEventKind::ApprovalGranted,
                AuditEventKind::ApprovalConsumed,
            ],
        );
        let mut content = sample_content(1, "tx-after");
        content.identity = ChainIdentity::V2 {
            caller_role: "Dev",
            event_tip: &events[1].chain_hash,
        };
        let hash = key.chain_hash(&content, "");
        let tx_rows = vec![row_for(&content, "", hash)];

        assert_eq!(
            verify_event_binding(&tx_rows, &events),
            BindingOutcome::Consistent {
                bindings_checked: 1
            }
        );

        let truncated = &events[..1];
        assert_eq!(
            verify_event_chain(&key, truncated),
            VerifyOutcome::Intact { rows_checked: 1 },
            "a truncated event chain still walks clean; the binding is the detector"
        );
        match verify_event_binding(&tx_rows, truncated) {
            BindingOutcome::MissingEvent {
                transaction_seq, ..
            } => assert_eq!(transaction_seq, 1),
            other => panic!("expected MissingEvent, got {other:?}"),
        }
    }

    #[test]
    fn legacy_rows_carry_no_binding_to_check() {
        // Rows written before the migration never committed to an event tip.
        // They must not be counted as bindings, and must not fail the check.
        let key = fixed_key();
        let mut content = sample_content(1, "tx-legacy");
        content.identity = ChainIdentity::LegacyV1;
        let hash = key.chain_hash(&content, "");
        let rows = vec![row_for(&content, "", hash)];
        assert_eq!(
            verify_event_binding(&rows, &[]),
            BindingOutcome::Consistent {
                bindings_checked: 0
            }
        );
    }

    #[test]
    fn a_detected_break_outranks_an_inconclusive_check_in_the_exit_code() {
        // If one check proves tampering and another merely cannot run, the
        // command must report the tamper. Reporting 2 ("could not verify")
        // would let a CI gate that treats 2 as a skip wave a broken chain
        // through.
        let verification = AuditVerification {
            chain: VerifyOutcome::Broken {
                rows_checked: 1,
                first_broken_seq: 2,
                first_broken_transaction_id: "tx".to_string(),
                expected: "e".to_string(),
                actual: "a".to_string(),
            },
            events: VerifyOutcome::CannotVerify {
                reason: "no key".to_string(),
            },
            binding: BindingOutcome::Consistent {
                bindings_checked: 0,
            },
            attribution: None,
            status: None,
        };
        assert_eq!(verification.exit_code(), 1);
    }

    #[test]
    fn a_clean_transaction_chain_does_not_mask_a_broken_event_chain() {
        let verification = AuditVerification {
            chain: VerifyOutcome::Intact { rows_checked: 3 },
            events: VerifyOutcome::Intact { rows_checked: 1 },
            binding: BindingOutcome::MissingEvent {
                transaction_seq: 3,
                event_tip: "abc".to_string(),
            },
            attribution: None,
            status: None,
        };
        assert_eq!(verification.exit_code(), 1);
    }

    #[test]
    fn all_three_clean_is_exit_zero() {
        let verification = AuditVerification {
            chain: VerifyOutcome::Intact { rows_checked: 3 },
            events: VerifyOutcome::Intact { rows_checked: 2 },
            binding: BindingOutcome::Consistent {
                bindings_checked: 1,
            },
            attribution: None,
            status: None,
        };
        assert_eq!(verification.exit_code(), 0);
    }

    #[test]
    fn binding_exit_codes_split_clean_tampered_and_unchecked() {
        assert_eq!(
            binding_outcome_to_exit_code(&BindingOutcome::Consistent {
                bindings_checked: 0
            }),
            0
        );
        assert_eq!(
            binding_outcome_to_exit_code(&BindingOutcome::MissingEvent {
                transaction_seq: 7,
                event_tip: "abc".to_string()
            }),
            1
        );
        assert_eq!(binding_outcome_to_exit_code(&BindingOutcome::NotChecked), 2);
    }

    #[test]
    fn intact_chain_verifies() {
        let key = fixed_key();
        let rows = build_chain(&key, 5);
        let outcome = verify_chain(&key, &rows);
        assert_eq!(outcome, VerifyOutcome::Intact { rows_checked: 5 });
        assert_eq!(outcome_to_exit_code(&outcome), 0);
    }

    #[test]
    fn empty_chain_verifies() {
        let key = fixed_key();
        let outcome = verify_chain(&key, &[]);
        assert_eq!(outcome, VerifyOutcome::Intact { rows_checked: 0 });
    }

    #[test]
    fn tampered_summary_breaks_chain_at_first_offending_row() {
        let key = fixed_key();
        let mut rows = build_chain(&key, 3);
        // Mutate summary on row 1 (seq=2). Hash mismatch should be detected.
        rows[1].summary = "TAMPERED".to_string();
        let outcome = verify_chain(&key, &rows);
        match outcome {
            VerifyOutcome::Broken {
                first_broken_seq, ..
            } => assert_eq!(first_broken_seq, 2),
            other => panic!("expected Broken, got {other:?}"),
        }
    }

    #[test]
    fn deleted_middle_row_breaks_chain_via_prev_hash_mismatch() {
        let key = fixed_key();
        let mut rows = build_chain(&key, 4);
        // Remove row at seq=2 entirely. Row 3's prev_chain_hash now mismatches.
        rows.remove(1);
        let outcome = verify_chain(&key, &rows);
        match outcome {
            VerifyOutcome::Broken {
                first_broken_seq, ..
            } => assert_eq!(
                first_broken_seq, 3,
                "first broken row is the one whose prev_hash refers to deleted row"
            ),
            other => panic!("expected Broken, got {other:?}"),
        }
    }

    #[test]
    fn inserted_forged_row_breaks_chain() {
        // Counterpart to `deleted_middle_row_…`. An attacker who managed to
        // insert a fabricated row between two genuine ones still cannot
        // produce a `chain_hash` that links the insertion back to the prior
        // row's hash, so verification must flag the forgery at the inserted
        // row (or at the immediately following genuine row whose
        // `prev_chain_hash` no longer matches its real predecessor).
        let key = fixed_key();
        let mut rows = build_chain(&key, 3);

        // Splice in a new row between seq=1 and seq=2 with a fabricated hash.
        let forged = ChainRow {
            // Carries a principal on purpose: without one the row is rejected as
            // self-contradictory *before* any signature is checked, and this test
            // exists to prove the walk stops on a bad signature.
            caller_principal: Some("uid:1000".to_string()),
            seq: 2,
            key_id: CURRENT_KEY_ID.to_string(),
            transaction_id: "tx-forged".to_string(),
            request_id: "req-forged".to_string(),
            request_hash: "hash-forged".to_string(),
            action_name: "InstallFlatpak".to_string(),
            risk_level: RiskLevel::Medium,
            summary: "Forged row".to_string(),
            approval_id: None,
            warnings_json: "[]".to_string(),
            created_at: "2026-04-25T13:00:00Z".to_string(),
            // Plausible prev_chain_hash chosen to look intact at boundary.
            prev_chain_hash: rows[0].chain_hash.clone(),
            // Not a valid signature; verification must reject this.
            chain_hash: "0".repeat(HASH_HEX_LEN),
            chain_version: CHAIN_VERSION_CURRENT,
            caller_role: Some("Dev".to_string()),
            event_tip: Some(String::new()),
        };

        // Renumber the genuine seq=2/3 rows so seq is still 1..=4.
        let mut rest: Vec<ChainRow> = rows.split_off(1);
        for r in rest.iter_mut() {
            r.seq += 1;
        }
        rows.push(forged);
        rows.extend(rest);

        // The fixture is deterministic: the forged row sits at seq=2 with a
        // signature that cannot verify, so the walk must stop exactly there.
        // Accepting "2 or 3" let an off-by-one in `verify_rows` pass.
        let outcome = verify_chain(&key, &rows);
        match outcome {
            VerifyOutcome::Broken {
                first_broken_seq, ..
            } => assert_eq!(
                first_broken_seq, 2,
                "the verifier must flag the forged row itself, not a later one"
            ),
            other => panic!("expected Broken, got {other:?}"),
        }
    }

    // ── Ed25519 public-key verification / non-repudiation ─────────────────

    #[test]
    fn signature_verifies_under_exported_public_key() {
        // The auditor path: verify with only the public key.
        let key = fixed_key();
        let rows = build_chain(&key, 4);
        let outcome = verify_chain_with_pubkey(&key.verifying_key_hex(), &rows);
        assert_eq!(outcome, VerifyOutcome::Intact { rows_checked: 4 });
    }

    #[test]
    fn foreign_public_key_cannot_validate_chain() {
        // Non-repudiation: a different keypair's public key neither validates
        // the chain nor (by construction) could forge it. This is the property
        // the old symmetric HMAC could not provide.
        let signer = AuditKey::from_bytes(vec![0x11; 32]);
        let rows = build_chain(&signer, 3);
        let other = AuditKey::from_bytes(vec![0x22; 32]);
        let outcome = verify_chain_with_pubkey(&other.verifying_key_hex(), &rows);
        assert!(matches!(
            outcome,
            VerifyOutcome::Broken {
                first_broken_seq: 1,
                ..
            }
        ));
    }

    #[test]
    fn verifying_key_hex_is_a_32_byte_public_key() {
        let key = fixed_key();
        let vk_hex = key.verifying_key_hex();
        assert_eq!(
            vk_hex.len(),
            64,
            "32-byte ed25519 public key = 64 hex chars"
        );
        assert!(hex::decode(&vk_hex).is_ok());
    }

    /// #619 — the fingerprint is a name for the public key, so it is the SHA-256 of
    /// the *raw 32 bytes*, not of the hex string, and not a hash of the private
    /// seed. Each of those mistakes is a plausible one-line slip and each produces a
    /// value of the right shape, which is why they are asserted against explicitly
    /// rather than through a round trip of the same helper.
    #[test]
    fn fingerprint_hex_is_the_sha256_of_the_raw_public_key_bytes() {
        let key = fixed_key();
        let vk_hex = key.verifying_key_hex();
        let raw = hex::decode(&vk_hex).unwrap();

        let fp = key.fingerprint_hex();
        assert_eq!(fp.len(), 64, "sha256 hex is 64 chars: {fp}");
        assert!(
            fp.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "lowercase hex only: {fp}"
        );
        // Recompute independently, with a fresh hasher over the decoded bytes.
        assert_eq!(fp, hex::encode(Sha256::digest(&raw)));
        // Not a hash of the hex text, and never the key itself.
        assert_ne!(fp, hex::encode(Sha256::digest(vk_hex.as_bytes())));
        assert_ne!(fp, vk_hex);
        // Not a hash of the private seed, which would name the secret instead of
        // the public half an auditor can check.
        assert_ne!(fp, hex::encode(Sha256::digest(key.signing.as_bytes())));
    }

    #[test]
    fn two_keys_have_different_fingerprints() {
        let a = AuditKey::from_bytes(vec![0x11; 32]);
        let b = AuditKey::from_bytes(vec![0x22; 32]);
        assert_ne!(a.fingerprint_hex(), b.fingerprint_hex());
    }

    #[test]
    fn the_shared_helper_agrees_with_the_accessor_and_rejects_junk() {
        let key = fixed_key();
        assert_eq!(
            fingerprint_of_verifying_key_hex(&key.verifying_key_hex()),
            Some(key.fingerprint_hex()),
            "the daemon and the audit CLI must compute the same fingerprint"
        );
        // Same tolerance as `parse_verifying_key`: surrounding whitespace is fine,
        // a short key or non-hex is not.
        assert_eq!(
            fingerprint_of_verifying_key_hex(&format!("  {}\n", key.verifying_key_hex())),
            Some(key.fingerprint_hex())
        );
        assert_eq!(fingerprint_of_verifying_key_hex("not-a-key"), None);
        assert_eq!(fingerprint_of_verifying_key_hex(""), None);
        assert_eq!(fingerprint_of_verifying_key_hex(&"z".repeat(64)), None);
        assert_eq!(fingerprint_of_verifying_key_hex(&"ab".repeat(31)), None);
    }

    #[test]
    fn malformed_signature_hex_is_broken_not_panic() {
        let key = fixed_key();
        let mut rows = build_chain(&key, 2);
        rows[0].chain_hash = "not-valid-hex!!".to_string();
        let outcome = verify_chain(&key, &rows);
        assert!(matches!(
            outcome,
            VerifyOutcome::Broken {
                first_broken_seq: 1,
                ..
            }
        ));
    }

    #[test]
    fn bad_public_key_hex_yields_cannot_verify() {
        let key = fixed_key();
        let rows = build_chain(&key, 1);
        let outcome = verify_chain_with_pubkey("zz", &rows);
        assert!(matches!(outcome, VerifyOutcome::CannotVerify { .. }));
    }

    #[test]
    fn load_or_generate_writes_public_key_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit-key");
        let key = AuditKey::load_or_generate(&path).unwrap();
        let pub_path = dir.path().join("audit-key.pub");
        assert!(pub_path.exists(), "public key sidecar must be written");
        let pub_hex = std::fs::read_to_string(&pub_path).unwrap();
        assert_eq!(pub_hex.trim(), key.verifying_key_hex());
    }

    #[test]
    fn wrong_key_id_yields_cannot_verify() {
        let key = fixed_key();
        let mut rows = build_chain(&key, 2);
        rows[0].key_id = "v99".to_string();
        let outcome = verify_chain(&key, &rows);
        assert!(matches!(outcome, VerifyOutcome::CannotVerify { .. }));
        assert_eq!(outcome_to_exit_code(&outcome), 2);
    }

    #[test]
    fn exit_code_for_each_outcome() {
        assert_eq!(
            outcome_to_exit_code(&VerifyOutcome::Intact { rows_checked: 0 }),
            0
        );
        assert_eq!(
            outcome_to_exit_code(&VerifyOutcome::Broken {
                rows_checked: 0,
                first_broken_seq: 1,
                first_broken_transaction_id: String::new(),
                expected: String::new(),
                actual: String::new(),
            }),
            1
        );
        assert_eq!(
            outcome_to_exit_code(&VerifyOutcome::CannotVerify {
                reason: String::new()
            }),
            2
        );
    }

    // ── AuditKey file management ──────────────────────────────────────────

    #[test]
    fn load_or_generate_creates_with_0600_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit-key");
        let _key = AuditKey::load_or_generate(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn load_or_generate_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit-key");
        let key1_bytes = {
            let _ = AuditKey::load_or_generate(&path).unwrap();
            std::fs::read(&path).unwrap()
        };
        let _ = AuditKey::load_or_generate(&path).unwrap();
        let key2_bytes = std::fs::read(&path).unwrap();
        assert_eq!(key1_bytes, key2_bytes, "second load must not regenerate");
    }

    #[test]
    fn rejects_world_readable_key_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit-key");
        std::fs::write(&path, vec![0u8; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let result = AuditKey::load_or_generate(&path);
        assert!(matches!(
            result,
            Err(AuditKeyError::UnsafePermissions { .. })
        ));
    }

    #[test]
    fn rejects_short_key_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit-key");
        std::fs::write(&path, vec![0u8; 8]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let result = AuditKey::load_or_generate(&path);
        assert!(matches!(result, Err(AuditKeyError::KeyTooShort { .. })));
    }

    // ── Debug redaction (HI-17 secret hygiene) ────────────────────────────

    /// `Debug` must never expose the Ed25519 private key material, neither raw bytes,
    /// nor their hex encoding. A derived `Debug` would dump the bytes the
    /// moment anyone wrote `tracing::debug!("{key:?}")`.
    #[test]
    fn debug_redacts_key_bytes_and_their_hex_encoding() {
        // Use a distinctive byte pattern so accidental leaks are obvious.
        let raw = (0u8..32).collect::<Vec<u8>>();
        let key = AuditKey::from_bytes(raw.clone());
        let dbg = format!("{key:?}");

        assert!(
            dbg.contains("redacted"),
            "Debug output must contain the literal 'redacted' marker, got: {dbg}"
        );

        // Hex encoding of the bytes must NOT appear, in either case.
        let hex_lower = hex::encode(&raw);
        let hex_upper = hex::encode_upper(&raw);
        assert!(
            !dbg.contains(&hex_lower),
            "Debug output leaks lowercase hex of key bytes: {dbg}"
        );
        assert!(
            !dbg.contains(&hex_upper),
            "Debug output leaks uppercase hex of key bytes: {dbg}"
        );

        // Each individual byte's two-hex-char form must also be absent. This
        // catches the case where a future change splits the bytes across the
        // formatter and prints them piecewise.
        for b in &raw {
            let pair = format!("{b:02x}");
            // 1-byte values 0x00..0x0f render as "00".."0f" — too short to
            // assert against safely (collides with key_id "v1" etc.). Only
            // check 2-char forms that cannot incidentally match the rest of
            // the Debug output.
            if *b >= 0x10 && pair != "1e" && pair != "1f" {
                assert!(
                    !dbg.contains(&pair),
                    "Debug output leaks byte {b:#04x} as {pair:?}: {dbg}"
                );
            }
        }
    }

    /// Operators triaging a chain break need to know which key generation
    /// produced a row. `key_id` is not secret and must remain visible.
    #[test]
    fn debug_preserves_key_id() {
        let key = AuditKey::from_bytes(vec![0xff; 32]);
        let dbg = format!("{key:?}");
        assert!(
            dbg.contains("key_id"),
            "Debug output must label the key_id field: {dbg}"
        );
        assert!(
            dbg.contains(CURRENT_KEY_ID),
            "Debug output must contain the key_id value {CURRENT_KEY_ID:?}: {dbg}"
        );
    }

    // ── signed checkpoints (anti-truncation / anti-rewrite) ───────────────

    #[test]
    fn checkpoint_consistent_with_intact_chain() {
        let key = fixed_key();
        let rows = build_chain(&key, 5);
        let cp = key.sign_checkpoint(3, &rows[2].chain_hash, "2026-04-24T12:00:00Z");
        let outcome = verify_checkpoints(&key.verifying_key_hex(), &rows, &[cp]);
        assert_eq!(
            outcome,
            CheckpointOutcome::Consistent {
                checkpoints_checked: 1
            }
        );
    }

    #[test]
    fn checkpoint_detects_truncation() {
        let key = fixed_key();
        let full = build_chain(&key, 5);
        // Anchor a checkpoint at the tip (seq=5); later the chain is cut to 3.
        let cp = key.sign_checkpoint(5, &full[4].chain_hash, "2026-04-24T12:00:00Z");
        let truncated = &full[..3];
        let outcome = verify_checkpoints(&key.verifying_key_hex(), truncated, &[cp]);
        assert!(matches!(
            outcome,
            CheckpointOutcome::Truncated {
                checkpoint_seq: 5,
                current_max_seq: 3
            }
        ));
    }

    #[test]
    fn checkpoint_detects_rewrite() {
        let key = fixed_key();
        let mut rows = build_chain(&key, 4);
        let cp = key.sign_checkpoint(3, &rows[2].chain_hash, "2026-04-24T12:00:00Z");
        // Rewrite the row at seq=3 after the checkpoint was anchored.
        rows[2].chain_hash = "0".repeat(HASH_HEX_LEN);
        let outcome = verify_checkpoints(&key.verifying_key_hex(), &rows, &[cp]);
        assert!(matches!(
            outcome,
            CheckpointOutcome::TipMismatch { seq: 3, .. }
        ));
    }

    #[test]
    fn checkpoint_bad_signature_detected() {
        let key = fixed_key();
        let rows = build_chain(&key, 3);
        let mut cp = key.sign_checkpoint(2, &rows[1].chain_hash, "2026-04-24T12:00:00Z");
        cp.signature = "0".repeat(HASH_HEX_LEN); // not a valid signature
        let outcome = verify_checkpoints(&key.verifying_key_hex(), &rows, &[cp]);
        assert!(matches!(
            outcome,
            CheckpointOutcome::BadSignature { seq: 2 }
        ));
    }

    #[test]
    fn checkpoint_foreign_key_rejected() {
        // A checkpoint signed by one key must not verify under another key.
        let signer = AuditKey::from_bytes(vec![0x11; 32]);
        let rows = build_chain(&signer, 3);
        let cp = signer.sign_checkpoint(2, &rows[1].chain_hash, "2026-04-24T12:00:00Z");
        let other = AuditKey::from_bytes(vec![0x22; 32]);
        let outcome = verify_checkpoints(&other.verifying_key_hex(), &rows, &[cp]);
        assert!(matches!(
            outcome,
            CheckpointOutcome::BadSignature { seq: 2 }
        ));
    }

    #[test]
    fn pubkey_verify_detects_tampered_middle_row() {
        // The core auditor claim: with only the public key, a mutated field in
        // a non-first row is detected at that exact seq.
        let key = fixed_key();
        let mut rows = build_chain(&key, 4);
        rows[2].summary = "TAMPERED".to_string();
        let outcome = verify_chain_with_pubkey(&key.verifying_key_hex(), &rows);
        assert!(matches!(
            outcome,
            VerifyOutcome::Broken {
                first_broken_seq: 3,
                ..
            }
        ));
    }

    #[test]
    fn multiple_checkpoints_all_consistent() {
        let key = fixed_key();
        let rows = build_chain(&key, 5);
        let cps = vec![
            key.sign_checkpoint(2, &rows[1].chain_hash, "2026-04-24T12:00:00Z"),
            key.sign_checkpoint(3, &rows[2].chain_hash, "2026-04-24T12:05:00Z"),
            key.sign_checkpoint(5, &rows[4].chain_hash, "2026-04-24T12:10:00Z"),
        ];
        assert_eq!(
            verify_checkpoints(&key.verifying_key_hex(), &rows, &cps),
            CheckpointOutcome::Consistent {
                checkpoints_checked: 3
            }
        );
    }

    #[test]
    fn middle_checkpoint_failure_is_reported() {
        // Earlier-consistent checkpoints must not mask a later failure.
        let key = fixed_key();
        let mut rows = build_chain(&key, 5);
        let cps = vec![
            key.sign_checkpoint(2, &rows[1].chain_hash, "2026-04-24T12:00:00Z"),
            key.sign_checkpoint(3, &rows[2].chain_hash, "2026-04-24T12:05:00Z"),
            key.sign_checkpoint(5, &rows[4].chain_hash, "2026-04-24T12:10:00Z"),
        ];
        rows[2].chain_hash = "0".repeat(HASH_HEX_LEN); // rewrite what cp #2 commits to
        assert!(matches!(
            verify_checkpoints(&key.verifying_key_hex(), &rows, &cps),
            CheckpointOutcome::TipMismatch { seq: 3, .. }
        ));
    }

    #[test]
    fn checkpoint_created_at_is_signed() {
        // created_at is inside the signed message: backdating invalidates it.
        let key = fixed_key();
        let rows = build_chain(&key, 3);
        let mut cp = key.sign_checkpoint(3, &rows[2].chain_hash, "2026-04-24T12:00:00Z");
        cp.created_at = "2020-01-01T00:00:00Z".to_string();
        assert!(matches!(
            verify_checkpoints(&key.verifying_key_hex(), &rows, &[cp]),
            CheckpointOutcome::BadSignature { .. }
        ));
    }

    #[test]
    fn checkpoint_seq_is_signed() {
        // seq is inside the signed message: moving it invalidates the signature.
        let key = fixed_key();
        let rows = build_chain(&key, 3);
        let mut cp = key.sign_checkpoint(3, &rows[2].chain_hash, "2026-04-24T12:00:00Z");
        cp.seq = 2;
        assert!(matches!(
            verify_checkpoints(&key.verifying_key_hex(), &rows, &[cp]),
            CheckpointOutcome::BadSignature { seq: 2 }
        ));
    }

    #[test]
    fn checkpoint_detects_full_wipe() {
        // The whole chain deleted: the anchored tip cannot be reproduced.
        let key = fixed_key();
        let full = build_chain(&key, 3);
        let cp = key.sign_checkpoint(3, &full[2].chain_hash, "2026-04-24T12:00:00Z");
        assert!(matches!(
            verify_checkpoints(&key.verifying_key_hex(), &[], &[cp]),
            CheckpointOutcome::Truncated {
                checkpoint_seq: 3,
                current_max_seq: 0
            }
        ));
    }

    #[test]
    fn domain_tags_are_distinct_and_prefix_free() {
        // Security invariant: row and checkpoint signatures can never
        // cross-verify because their signed messages start with distinct,
        // prefix-free domain tags.
        // Checked pairwise over the whole set rather than as a hand-written
        // list: adding a fourth tag to a hand-written list silently leaves the
        // new tag unchecked against the old ones.
        let tags: [(&str, &[u8]); 5] = [
            ("row", ROW_DOMAIN),
            ("checkpoint", CHECKPOINT_DOMAIN),
            ("approval", APPROVAL_DOMAIN),
            ("event", EVENT_DOMAIN),
            ("request_hash", REQUEST_HASH_DOMAIN),
        ];
        for (i, (name_a, a)) in tags.iter().enumerate() {
            for (name_b, b) in tags.iter().skip(i + 1) {
                assert_ne!(a, b, "{name_a} and {name_b} share a domain tag");
                assert!(!a.starts_with(b), "{name_a} is prefixed by {name_b}");
                assert!(!b.starts_with(a), "{name_b} is prefixed by {name_a}");
            }
        }
    }

    #[test]
    fn approval_receipt_framing_is_injective() {
        // The signed receipt message must be injective in
        // (transaction_id, request_hash). Without `push_field` escaping, the
        // ambiguous pair below would collide because a raw 0x1F separator
        // cannot be distinguished from a 0x1F inside a field value.
        let key = fixed_key();
        let sep = "\u{1f}";
        let a = key.approval_receipt(&format!("tx{sep}b"), "c");
        let b = key.approval_receipt("tx", &format!("b{sep}c"));
        assert_ne!(a, b, "0x1F in a field must not alias distinct receipts");

        // Sanity: the derivation is deterministic (Ed25519, same inputs).
        assert_eq!(
            key.approval_receipt("tx-1", "hash-1"),
            key.approval_receipt("tx-1", "hash-1"),
        );
        // And the commitment is exactly SHA-256 of the receipt.
        assert_eq!(
            key.approval_commitment("tx-1", "hash-1"),
            approval_receipt_digest(&key.approval_receipt("tx-1", "hash-1")),
        );
    }
}
