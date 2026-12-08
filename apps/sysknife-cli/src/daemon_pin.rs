//! The daemon-key pin (#619).
//!
//! `SYSKNIFE_DAEMON_KEY` (or `[daemon] daemon_key`) says *"this is the audit key I
//! trust"*. `sysknife doctor` prints the fingerprint to paste into it, and every
//! command that trusts a key refuses when the key it found is a different one.
//!
//! Two things about the design are load-bearing and are the reason this is a pure
//! module with its own test matrix rather than `if`s scattered through the
//! dispatcher:
//!
//! 1. **There are exactly two ways a command learns the key it is trusting.** A
//!    *daemon probe* (`doctor`, `history`, `approve`, `<intent>`, the REPL,
//!    `mcp-server`) asks the daemon over the socket; a *key file* (`audit verify`,
//!    `audit checkpoint`) reads the local store and never opens the socket at all.
//!    Both funnel into [`check_pin`], so the trap below cannot exist on one path
//!    and not the other.
//! 2. **Absent is never a match.** An older daemon does not report a fingerprint
//!    at all, and "the daemon said nothing" must fail a pin rather than pass it.
//!    That is why the comparison cannot be "are the two strings equal".

use subtle::ConstantTimeEq;

/// Environment variable holding the pin. Also settable as `[daemon] daemon_key`.
pub(crate) const PIN_ENV: &str = "SYSKNIFE_DAEMON_KEY";

/// What the pin decided about the key a command found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Pin {
    /// No pin is configured. Nothing to enforce, and no I/O was performed — this
    /// is the whole cost model of the feature.
    NotPinned,
    /// The pin and the discovered key are the same key.
    Matches,
    /// The pin names one key; the command found another.
    Mismatch { expected: String, actual: String },
    /// A pin is set, but the other side reported no fingerprint. An older daemon,
    /// or an empty field. This is the trap: it is a failure, never a pass.
    Unreported { expected: String },
    /// The pin is not a fingerprint, so it cannot be compared against anything.
    Malformed { value: String },
}

/// The pin from the environment, trimmed. A blank value stays `Some("")` so it is
/// reported as malformed rather than treated as unset: a variable that is set to
/// nothing is a mistake to surface, not a way to silently disable the guard.
pub(crate) fn pin_from_env() -> Option<String> {
    std::env::var(PIN_ENV).ok().map(|v| v.trim().to_string())
}

/// True for exactly 64 lowercase hexadecimal characters — the width and alphabet
/// of a SHA-256 digest, and the same shape `fleet.rs` requires of an inventory key.
fn is_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Decide whether the key a command found may be used, given the pin.
///
/// The only place the pin is compared. `reported` is whatever the other side
/// says its key is: a daemon's fingerprint, or one this process computed from a
/// key file.
pub(crate) fn check_pin(pin: Option<&str>, reported: Option<&str>) -> Pin {
    // No pin, no requirement — and no I/O was performed to get here, which is the
    // whole cost model: an operator who does not pin pays nothing.
    let Some(expected) = pin else {
        return Pin::NotPinned;
    };

    // A pin that is not a fingerprint cannot be compared against anything. Fail
    // closed rather than treating a typo as "unset": silently disabling the guard
    // is exactly the failure mode a pin exists to prevent.
    if !is_fingerprint(expected) {
        return Pin::Malformed {
            value: expected.to_string(),
        };
    }

    // The trap (#619). An older daemon sends no fingerprint; an empty or blank
    // field is the same answer from a client's point of view. "I could not tell
    // you" is never "it matches". This is why the comparison cannot simply be
    // `expected == actual`, which would make `None` fail open in the natural
    // spelling of it.
    match reported.map(str::trim) {
        None | Some("") => Pin::Unreported {
            expected: expected.to_string(),
        },
        Some(actual) => {
            // Both branches of a validated pin are 64 bytes and a fingerprint is
            // not secret — it names a public key — so comparing in constant time
            // buys nothing an attacker can use. It is done anyway because
            // CONTRIBUTING's trust-boundary rule 6 asks it of every comparison on
            // this boundary, and a reviewer should not have to re-derive which
            // comparisons are the interesting ones. A length check first is fine
            // (auth.rs:339): the length is public.
            if actual.len() != expected.len() {
                return Pin::Mismatch {
                    expected: expected.to_string(),
                    actual: actual.to_string(),
                };
            }
            let same: bool = expected.as_bytes().ct_eq(actual.as_bytes()).unwrap_u8() == 1;
            if same {
                Pin::Matches
            } else {
                Pin::Mismatch {
                    expected: expected.to_string(),
                    actual: actual.to_string(),
                }
            }
        }
    }
}

/// The key-file arm of the pin, for `audit verify` and `audit checkpoint`.
///
/// `key_hex` is the hex Ed25519 public key the command is about to trust, and
/// `source` names where it came from so the reason can point at it. Returns the
/// reason to refuse (the caller routes it to `cannot_verify_all` → exit 2), or
/// `None` when the pin is absent or satisfied.
///
/// A key that will not parse yields `None` here: its own pre-existing "cannot
/// verify" reason is more accurate than a pin verdict, and inventing a mismatch
/// against an unparseable key would send the operator to the wrong fix.
///
/// This is deliberately *not* a second rule set. It computes the fingerprint with
/// the same helper the daemon uses and funnels into [`check_pin`], so the
/// absent-field trap cannot hold on the socket path and be missing here.
pub(crate) fn check_key_file_pin(pin: Option<&str>, key_hex: &str, source: &str) -> Option<String> {
    let pin = pin?;
    let fingerprint = sysknife_daemon::audit_chain::fingerprint_of_verifying_key_hex(key_hex)?;
    // Each reason here is a bare clause, matching the other `cannot_verify_all`
    // callers in `runner.rs` ("public key file … could not be read", "audit key not
    // found …"): the renderer prefixes the verdict itself, so a reason that began
    // "cannot verify:" would print that twice.
    match check_pin(Some(pin), Some(&fingerprint)) {
        Pin::Matches | Pin::NotPinned => None,
        Pin::Mismatch { expected, actual } => Some(format!(
            "the audit key at {source} is not the daemon key this host is pinned to.\n  \
             {PIN_ENV}: {expected}\n  key file fingerprint: {actual}\n\
             Unset {PIN_ENV}, or point --pubkey at the pinned host's <audit-key>.pub."
        )),
        // Not reachable through `check_key_file_pin`'s own call above — the
        // fingerprint it passes is always `Some` — but a key file whose
        // fingerprint were missing would be exactly the trap, so say so rather
        // than fall through to a pass.
        Pin::Unreported { expected } => Some(format!(
            "{PIN_ENV} is set but the fingerprint of the audit key at {source} could not be \
             established.\n  {PIN_ENV}: {expected}\n\
             Unset {PIN_ENV}, or check that {source} holds a 32-byte Ed25519 public key."
        )),
        Pin::Malformed { value } => Some(format!(
            "{PIN_ENV} is not a fingerprint: expected 64 lowercase hexadecimal \
             characters, got {value:?}.\nUnset {PIN_ENV}, or set it to the value \
             `sysknife doctor` prints as `audit key`."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real Ed25519 public key in the shape the `.pub` file has: 64 lowercase
    /// hex chars of the 32 raw bytes.
    fn key_hex(seed: u8) -> String {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut bytes = [0u8; 32];
        bytes[0] = seed;
        // Write the seed by hand so the test does not depend on the RNG.
        let path = dir.path().join("audit-key");
        std::fs::write(&path, bytes).expect("write seed");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        sysknife_daemon::audit_chain::AuditKey::load_or_generate(&path)
            .expect("load key")
            .verifying_key_hex()
    }

    /// The fingerprint of a key, computed with the same helper the daemon and the
    /// audit CLI use. This is the value an operator copies out of `doctor`.
    fn fingerprint(key_hex: &str) -> String {
        sysknife_daemon::audit_chain::fingerprint_of_verifying_key_hex(key_hex)
            .expect("the fixture key is valid")
    }

    // ------------------------------------------------------------------
    // The pin from the environment
    // ------------------------------------------------------------------

    #[test]
    fn unset_pin_is_not_pinned() {
        assert_eq!(
            check_pin(None, Some(&fingerprint(&key_hex(1)))),
            Pin::NotPinned
        );
        // Even with nothing reported: no pin means no requirement.
        assert_eq!(check_pin(None, None), Pin::NotPinned);
    }

    // ------------------------------------------------------------------
    // The trap (#619): a pinned run may not proceed without an answer
    // ------------------------------------------------------------------

    /// The named check from the issue. An old daemon sends no fingerprint; a
    /// pinned client must refuse. Written as its own test because this is the one
    /// behaviour the whole feature exists to guarantee.
    #[test]
    fn a_pinned_run_fails_when_the_daemon_reports_no_fingerprint() {
        let expected = fingerprint(&key_hex(1));
        assert_eq!(
            check_pin(Some(&expected), None),
            Pin::Unreported {
                expected: expected.clone()
            },
            "an absent fingerprint is never a match"
        );
    }

    #[test]
    fn an_empty_or_blank_fingerprint_counts_as_unreported_not_as_a_match() {
        let expected = fingerprint(&key_hex(1));
        for blank in ["", " ", "   ", "\t\n"] {
            assert_eq!(
                check_pin(Some(&expected), Some(blank)),
                Pin::Unreported {
                    expected: expected.clone()
                },
                "reported {blank:?} must fail closed"
            );
        }
    }

    // ------------------------------------------------------------------
    // The ordinary verdicts
    // ------------------------------------------------------------------

    #[test]
    fn the_same_key_matches() {
        let expected = fingerprint(&key_hex(1));
        assert_eq!(check_pin(Some(&expected), Some(&expected)), Pin::Matches);
    }

    #[test]
    fn a_different_key_is_a_mismatch_naming_both() {
        let expected = fingerprint(&key_hex(1));
        let actual = fingerprint(&key_hex(2));
        assert_ne!(expected, actual, "the fixture keys must differ");
        assert_eq!(
            check_pin(Some(&expected), Some(&actual)),
            Pin::Mismatch {
                expected: expected.clone(),
                actual: actual.clone()
            }
        );
    }

    // ------------------------------------------------------------------
    // A malformed pin fails closed
    // ------------------------------------------------------------------

    #[test]
    fn a_pin_that_is_not_a_fingerprint_is_malformed() {
        let reported = fingerprint(&key_hex(1));
        let valid = fingerprint(&key_hex(1));
        let uppercase = valid.to_ascii_uppercase();
        let too_short = &valid[..63];
        let too_long = format!("{valid}0");
        for bad in [
            "abc",
            "",
            "not-a-fingerprint",
            uppercase.as_str(),
            too_short,
            too_long.as_str(),
        ] {
            assert!(
                matches!(check_pin(Some(bad), Some(&reported)), Pin::Malformed { .. }),
                "{bad:?} must be refused as malformed, not compared"
            );
        }
        // A typo must not silently disable the guard: the malformed verdict holds
        // even when the daemon reported nothing at all.
        assert!(matches!(
            check_pin(Some("abc"), None),
            Pin::Malformed { .. }
        ));
    }

    // ------------------------------------------------------------------
    // The key-file arm: same rules, same trap
    // ------------------------------------------------------------------

    #[test]
    fn a_key_file_matching_the_pin_is_accepted_silently() {
        // The pin is the *fingerprint* of the key, which is what `doctor` prints —
        // not the key hex itself. Getting this backwards is the reviewer's first
        // suspicion, so the fixture computes it the way an operator would.
        let key = key_hex(1);
        let pin = fingerprint(&key);
        assert_eq!(check_key_file_pin(Some(&pin), &key, "test key"), None);
        assert_eq!(check_key_file_pin(None, &key, "test key"), None);
    }

    #[test]
    fn a_key_file_that_disagrees_with_the_pin_is_refused_naming_both_values() {
        let pin = fingerprint(&key_hex(1));
        let other = key_hex(2);
        let other_fingerprint = fingerprint(&other);
        let reason = check_key_file_pin(Some(&pin), &other, "/etc/sysknife/audit-key.pub")
            .expect("a different key must be refused");
        // The renderer prefixes `CANNOT VERIFY:`, so the reason itself must be a
        // bare clause. A reason that began "cannot verify:" would print the verdict
        // twice, which is how this was caught.
        assert!(
            !reason.starts_with("cannot verify"),
            "the reason must not repeat the renderer's verdict: {reason}"
        );
        assert!(
            reason.starts_with("the audit key at"),
            "the reason must lead with what is wrong: {reason}"
        );
        assert!(
            reason.contains("/etc/sysknife/audit-key.pub"),
            "the reason must say which key file it read: {reason}"
        );
        // Both values, each against the label it belongs to. Merely appearing is not
        // enough: a refusal that prints the pinned key as "key file fingerprint" tells
        // the operator the opposite of what happened, and a both-strings-are-present
        // check would pass it.
        assert!(
            reason.contains(&format!("{PIN_ENV}: {pin}")),
            "the pinned fingerprint must be labelled as the pin: {reason}"
        );
        assert!(
            reason.contains(&format!("key file fingerprint: {other_fingerprint}")),
            "the found fingerprint must be labelled as the key file's: {reason}"
        );
        let labelled = reason
            .lines()
            .filter(|l| l.contains("fingerprint:") || l.contains(&format!("{PIN_ENV}:")))
            .count();
        assert_eq!(labelled, 2, "exactly the two values, once each: {reason}");
    }

    #[test]
    fn a_key_file_that_does_not_parse_is_left_to_the_existing_cannot_verify_reason() {
        // A pin is set, but the file is not a key. Reporting a pin mismatch would
        // point the operator at the pin when the file is what is wrong.
        assert_eq!(
            check_key_file_pin(Some(&key_hex(1)), "not-a-key", "somewhere"),
            None
        );
    }

    #[test]
    fn a_malformed_pin_is_refused_on_the_key_file_path_too() {
        let key = key_hex(1);
        let reason = check_key_file_pin(Some("abc"), &key, "somewhere")
            .expect("a malformed pin must be refused, not ignored");
        assert!(
            reason.contains("SYSKNIFE_DAEMON_KEY"),
            "the reason must name the variable: {reason}"
        );
    }
}
