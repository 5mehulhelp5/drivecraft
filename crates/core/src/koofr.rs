//! Koofr: the email and the app password of the sign-in form, and the
//! errors of the sign-in.
//!
//! The user makes an app password on the website of Koofr. Koofr has no
//! session: rclone sends the email and the app password with each request
//! (basic authentication). So the app password stays in DriveCraft's rclone
//! file, in its obscured form, like the app password of Nextcloud. The user
//! can revoke it on the website, and the password of the account does not
//! change.
//!
//! rclone sets modification times (1 millisecond) and reads MD5 hashes. So
//! bisync can find the newer version.

use crate::i18n::later;

/// The page where the user makes and revokes app passwords.
pub const APP_PASSWORDS_PAGE: &str = "https://app.koofr.net/app/admin/preferences/password";

/// The error of rclone (v1.76.0) when Koofr refuses the email or the app
/// password, for example after the user revoked it. It is in lower case, for
/// `signin::expired`. The text comes from the Koofr client of rclone.
pub const AUTH_FAILED: &str = "invalid response status! got 401,";

/// True when Koofr refuses to download a file because of its extension, for
/// example "exe", "bat", "jar", "html", or "bin" (tested with a free account
/// in December 2026: the content has no effect, and the upload works). The
/// answer is HTTP 403 with this code.
pub fn is_blocked(error: &str) -> bool {
    error.contains("\"FileBlocked\"")
}

/// True for an email: one "@" with text on both sides, with no white space,
/// no control characters, and no colon (the separator of basic
/// authentication).
pub fn email(input: &str) -> bool {
    let input = input.trim();
    input
        .split_once('@')
        .is_some_and(|(user, host)| !user.is_empty() && !host.is_empty() && !host.contains('@'))
        && !input
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == ':')
}

/// True for an app password: not empty, with no control characters.
pub fn app_password(input: &str) -> bool {
    let input = input.trim();
    !input.is_empty() && !input.chars().any(char::is_control)
}

/// A clear reason for an error of the check at the sign-in, in English (the
/// caller translates it). None for an error that DriveCraft does not know:
/// then the caller shows the error of rclone.
pub fn explain(error: &str) -> Option<&'static str> {
    if error.to_lowercase().contains(AUTH_FAILED) {
        Some(later("Koofr does not accept this email or app password"))
    } else if error.contains("dial tcp") || error.contains("no such host") {
        Some(later("no connection to Koofr"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_form_values_are_checked() {
        assert!(email(" alice@example.com "));
        for wrong in [
            "",
            "alice",
            "@example.com",
            "alice@",
            "a@b@c",
            "a b@c",
            "a:b@c",
        ] {
            assert!(!email(wrong), "{wrong}");
        }
        assert!(app_password(" abcd efgh "));
        assert!(!app_password("  "));
        assert!(!app_password("abcd\nefgh"));
    }

    #[test]
    fn blocked_downloads_are_detected() {
        assert!(is_blocked(
            "failed to open source object: Invalid response status! Got 403, expected [200 206]; \
             headers: map[], content: {\"error\":{\"code\":\"FileBlocked\",\"message\":\"File \
             download restricted due to possible dangerous content\"}}"
        ));
        assert!(!is_blocked(
            "Invalid response status! Got 403, expected [200 206]"
        ));
    }

    #[test]
    fn sign_in_errors_get_a_reason() {
        // Errors of the Koofr backend of rclone v1.76.0.
        let reason = |e: &str| explain(e).unwrap_or_default();
        assert!(
            reason("Invalid response status! Got 401, expected [200]; headers: map[], content: ")
                .contains("app password")
        );
        assert!(
            reason(
                "Get \"https://app.koofr.net/api/v2/mounts\": dial tcp: lookup app.koofr.net: \
                 no such host"
            )
            .contains("no connection")
        );
        assert_eq!(
            explain("Invalid response status! Got 500, expected [200]; headers: map[]"),
            None
        );
    }
}
