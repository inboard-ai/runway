//! JWT authentication utilities.
//!
//! This module provides JWT token creation and verification.
//! Password hashing is NOT included - that's the responsibility of your IAM module.
//!
//! Verification runs in three steps: the signature, the registered claims
//! (`exp` with the configured [`leeway`](config::Auth::leeway), `iss` and
//! `aud` when configured), then the application's optional
//! [`Revocation`] hook. Every path that reads a bearer token
//! ([`verify_token`], [`extract_claims`], [`extract_user_id`],
//! `Context::require_user_id`) runs all three, so revoking a session takes
//! effect at every call site at once.

use std::time::Duration;

use hyper::http::HeaderMap;
use uuid::Uuid;

/// Trait for user types that can be authenticated.
///
/// Implement this trait for your user type to use with IAM.
pub trait User {
    fn id(&self) -> Uuid;
    fn email(&self) -> &str;
    fn password_hash(&self) -> &str;
}
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::config::{self, JwtAlgorithm};
use crate::error::{Error, Result};

const MIN_SECRET_LENGTH: usize = 32;

fn validate_secret(config: &config::Auth) -> Result<()> {
    if config.jwt_algorithm == JwtAlgorithm::HS256 && config.jwt_secret.len() < MIN_SECRET_LENGTH {
        return Err(Error::Config(format!(
            "JWT secret must be at least {MIN_SECRET_LENGTH} bytes"
        )));
    }
    Ok(())
}

/// Read a PEM key file from disk.
fn read_key_file(path: &str) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| Error::Config(format!("Failed to read key file {path}: {e}")))
}

/// Log a warning if issuer/audience are not configured.
pub fn warn_missing_claims(config: &config::Auth) {
    if config.jwt_issuer.is_none() {
        warn!("jwt_issuer is not set — tokens will not contain an 'iss' claim");
    }
    if config.jwt_audience.is_none() {
        warn!("jwt_audience is not set — tokens will not contain an 'aud' claim");
    }
}

/// JWT claims structure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// Subject (typically user ID)
    pub sub: String,
    /// Expiration time (Unix timestamp)
    pub exp: i64,
    /// Issued at (Unix timestamp)
    pub iat: i64,
    /// Issuer
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    /// Audience
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    /// Session id: the server-side session this token belongs to, which the
    /// [`Revocation`] hook can reject. Tokens minted before sessions existed
    /// carry none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Token id (RFC 7519 `jti`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

/// Decides whether a token whose signature and claims verified is still live.
///
/// The application installs one in [`config::Auth::revocation`]; typically it
/// rejects tokens whose `sid` names a revoked session. It runs on every
/// verification, so it must be cheap and must not block: keep the revoked set
/// in memory.
pub trait Revocation: Send + Sync {
    /// Return `Err(Error::TokenRevoked)` (or another error) to reject the token.
    fn check(&self, claims: &Claims) -> Result<()>;
}

/// A token to sign: its subject, plus what it carries beyond the configured
/// defaults.
///
/// ```ignore
/// let token = auth::Mint::new(user_id)
///     .lifetime(Duration::from_secs(900))
///     .session(sid)
///     .id(jti)
///     .sign(config.auth())?;
/// ```
#[derive(Debug, Clone)]
pub struct Mint {
    subject: String,
    lifetime: Option<Duration>,
    session: Option<String>,
    id: Option<String>,
    issuer: Option<String>,
}

impl Mint {
    /// A token for `subject` with the configured lifetime and no `sid`.
    pub fn new(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            lifetime: None,
            session: None,
            id: None,
            issuer: None,
        }
    }

    /// Override the configured lifetime (`token_expiry_hours`/`days`).
    pub fn lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = Some(lifetime);
        self
    }

    /// Bind the token to a server-side session (`sid`).
    pub fn session(mut self, sid: impl Into<String>) -> Self {
        self.session = Some(sid.into());
        self
    }

    /// Set the token id (`jti`).
    pub fn id(mut self, jti: impl Into<String>) -> Self {
        self.id = Some(jti.into());
        self
    }

    /// Set `iss` when the configuration does not. A configured `jwt_issuer`
    /// wins, because verification would reject any other value.
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// The lifetime this mint will use under `config`.
    pub fn lifetime_under(&self, config: &config::Auth) -> Duration {
        self.lifetime.unwrap_or_else(|| {
            let hours = config
                .token_expiry_hours
                .map(u64::from)
                .unwrap_or_else(|| u64::from(config.token_expiry_days) * 24);
            Duration::from_secs(hours * 3600)
        })
    }

    /// Sign the token.
    pub fn sign(&self, config: &config::Auth) -> Result<String> {
        validate_secret(config)?;
        let now = jiff::Timestamp::now().as_second();
        let lifetime = i64::try_from(self.lifetime_under(config).as_secs())
            .map_err(|_| Error::Config("token lifetime is out of range".into()))?;

        let claims = Claims {
            sub: self.subject.clone(),
            exp: now.saturating_add(lifetime),
            iat: now,
            iss: config.jwt_issuer.clone().or_else(|| self.issuer.clone()),
            aud: config.jwt_audience.clone(),
            sid: self.session.clone(),
            jti: self.id.clone(),
        };

        let (header, encoding_key) =
            match config.jwt_algorithm {
                JwtAlgorithm::HS256 => (
                    Header::new(Algorithm::HS256),
                    EncodingKey::from_secret(config.jwt_secret.as_bytes()),
                ),
                JwtAlgorithm::RS256 => {
                    let pem = read_key_file(config.jwt_private_key_path.as_deref().ok_or_else(
                        || Error::Config("jwt_private_key_path required for RS256".into()),
                    )?)?;
                    (
                        Header::new(Algorithm::RS256),
                        EncodingKey::from_rsa_pem(&pem)
                            .map_err(|e| Error::Config(format!("Invalid RSA private key: {e}")))?,
                    )
                }
                JwtAlgorithm::ES256 => {
                    let pem = read_key_file(config.jwt_private_key_path.as_deref().ok_or_else(
                        || Error::Config("jwt_private_key_path required for ES256".into()),
                    )?)?;
                    (
                        Header::new(Algorithm::ES256),
                        EncodingKey::from_ec_pem(&pem)
                            .map_err(|e| Error::Config(format!("Invalid EC private key: {e}")))?,
                    )
                }
            };

        encode(&header, &claims, &encoding_key)
            .map_err(|e| Error::Internal(format!("Token creation failed: {e}")))
    }
}

/// Create a JWT token for a user with the configured lifetime.
///
/// # Arguments
/// * `config` - Auth configuration with JWT secret and expiry settings
/// * `user_id` - The user ID to encode in the token's `sub` claim
pub fn create_token(config: &config::Auth, user_id: &str) -> Result<String> {
    Mint::new(user_id).sign(config)
}

/// Verify and decode a JWT token.
///
/// # Returns
/// - `Ok(Claims)` if the token is valid and live
/// - `Err(Error::TokenExpired)` if the token has expired (after `leeway`)
/// - `Err(Error::TokenRevoked)` (or the hook's error) if the
///   [`Revocation`] hook rejects it
/// - `Err(Error::InvalidToken)` for any other validation failure
pub fn verify_token(config: &config::Auth, token: &str) -> Result<Claims> {
    validate_secret(config)?;

    let algorithm = match config.jwt_algorithm {
        JwtAlgorithm::HS256 => Algorithm::HS256,
        JwtAlgorithm::RS256 => Algorithm::RS256,
        JwtAlgorithm::ES256 => Algorithm::ES256,
    };

    let mut validation = Validation::new(algorithm);
    validation.leeway = config.leeway;

    if let Some(ref issuer) = config.jwt_issuer {
        validation.set_issuer(&[issuer]);
    }
    if let Some(ref audience) = config.jwt_audience {
        validation.set_audience(&[audience]);
    }

    let decoding_key = match config.jwt_algorithm {
        JwtAlgorithm::HS256 => DecodingKey::from_secret(config.jwt_secret.as_bytes()),
        JwtAlgorithm::RS256 => {
            let pem =
                read_key_file(config.jwt_public_key_path.as_deref().ok_or_else(|| {
                    Error::Config("jwt_public_key_path required for RS256".into())
                })?)?;
            DecodingKey::from_rsa_pem(&pem)
                .map_err(|e| Error::Config(format!("Invalid RSA public key: {e}")))?
        }
        JwtAlgorithm::ES256 => {
            let pem =
                read_key_file(config.jwt_public_key_path.as_deref().ok_or_else(|| {
                    Error::Config("jwt_public_key_path required for ES256".into())
                })?)?;
            DecodingKey::from_ec_pem(&pem)
                .map_err(|e| Error::Config(format!("Invalid EC public key: {e}")))?
        }
    };

    let claims = decode::<Claims>(token, &decoding_key, &validation)
        .map_err(|e| match e.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => Error::TokenExpired,
            _ => Error::InvalidToken,
        })?
        .claims;

    if let Some(revocation) = &config.revocation {
        revocation.check(&claims)?;
    }

    Ok(claims)
}

/// Check if a token is past half its lifetime and should be refreshed.
pub fn should_refresh(claims: &Claims) -> bool {
    let now = jiff::Timestamp::now().as_second();
    let lifetime = claims.exp - claims.iat;
    let elapsed = now - claims.iat;
    lifetime > 0 && elapsed > lifetime / 2
}

/// Re-mint a token for sliding refresh, keeping its session binding.
pub(crate) fn renew(config: &config::Auth, claims: &Claims) -> Result<String> {
    let mint = Mint::new(&claims.sub);
    match &claims.sid {
        Some(sid) => mint.session(sid).sign(config),
        None => mint.sign(config),
    }
}

/// Extract the bearer token string from an Authorization header.
pub fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("Authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|v| {
            v.get(..7)
                .filter(|p| p.eq_ignore_ascii_case("bearer "))
                .map(|_| &v[7..])
        })
}

/// Verify the bearer token in the Authorization header and return its claims.
///
/// # Returns
/// - `Err(Error::Unauthorized)` if the header is missing
/// - the errors of [`verify_token`] otherwise
pub fn extract_claims(headers: &HeaderMap, config: &config::Auth) -> Result<Claims> {
    let token = extract_bearer_token(headers).ok_or(Error::Unauthorized)?;
    verify_token(config, token)
}

/// Extract user ID from the Authorization header.
///
/// Expects a Bearer token in the format: `Authorization: Bearer <token>`
///
/// # Returns
/// - `Ok(user_id)` if the token is valid
/// - `Err(Error::Unauthorized)` if the header is missing, or the errors of
///   [`verify_token`] if the token is not valid and live
pub fn extract_user_id(headers: &HeaderMap, config: &config::Auth) -> Result<String> {
    Ok(extract_claims(headers, config)?.sub)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn test_config() -> config::Auth {
        config::Auth {
            jwt_secret: "test_secret_key_for_testing_32b!!".to_string(),
            token_expiry_days: 1,
            ..Default::default()
        }
    }

    /// Sign arbitrary claims, bypassing `Mint`, to test verification edges.
    fn sign(config: &config::Auth, claims: &Claims) -> String {
        encode(
            &Header::new(Algorithm::HS256),
            claims,
            &EncodingKey::from_secret(config.jwt_secret.as_bytes()),
        )
        .unwrap()
    }

    fn claims_expiring(exp_offset: i64) -> Claims {
        let now = jiff::Timestamp::now().as_second();
        Claims {
            sub: "user-1".into(),
            exp: now + exp_offset,
            iat: now - 600,
            iss: None,
            aud: None,
            sid: None,
            jti: None,
        }
    }

    struct Revoked(&'static str);

    impl Revocation for Revoked {
        fn check(&self, claims: &Claims) -> Result<()> {
            match claims.sid.as_deref() {
                Some(sid) if sid == self.0 => Err(Error::TokenRevoked),
                _ => Ok(()),
            }
        }
    }

    #[test]
    fn test_create_and_verify_token() {
        let config = test_config();
        let user_id = "user-123";

        let token = create_token(&config, user_id).unwrap();
        let claims = verify_token(&config, &token).unwrap();

        assert_eq!(claims.sub, user_id);
    }

    #[test]
    fn test_invalid_token_returns_invalid_token() {
        let config = test_config();

        let result = verify_token(&config, "invalid.token.here");
        assert!(matches!(result, Err(Error::InvalidToken)));
    }

    #[test]
    fn test_wrong_secret_returns_invalid_token() {
        let config = test_config();
        let token = create_token(&config, "user-123").unwrap();

        let wrong_config = config::Auth {
            jwt_secret: "different_secret_that_is_32bytes!".to_string(),
            ..Default::default()
        };

        let result = verify_token(&wrong_config, &token);
        assert!(matches!(result, Err(Error::InvalidToken)));
    }

    #[test]
    fn test_missing_header_is_unauthorized() {
        let config = test_config();
        let result = extract_user_id(&HeaderMap::new(), &config);
        assert!(matches!(result, Err(Error::Unauthorized)));
    }

    #[test]
    fn test_token_contains_correct_claims() {
        let config = test_config();
        let user_id = "test-user-456";

        let token = create_token(&config, user_id).unwrap();
        let claims = verify_token(&config, &token).unwrap();

        assert_eq!(claims.sub, user_id);
        assert!(claims.iat > 0);
        assert!(claims.exp > claims.iat);
        assert!(claims.sid.is_none());
        assert!(claims.jti.is_none());
    }

    #[test]
    fn mint_carries_lifetime_session_and_id() {
        let config = test_config();
        let token = Mint::new("user-1")
            .lifetime(Duration::from_secs(60))
            .session("sid-1")
            .id("jti-1")
            .issuer("https://as.example")
            .sign(&config)
            .unwrap();
        let claims = verify_token(&config, &token).unwrap();
        assert_eq!(claims.exp - claims.iat, 60);
        assert_eq!(claims.sid.as_deref(), Some("sid-1"));
        assert_eq!(claims.jti.as_deref(), Some("jti-1"));
        assert_eq!(claims.iss.as_deref(), Some("https://as.example"));
    }

    #[test]
    fn configured_issuer_wins_over_mint_issuer() {
        let config = config::Auth {
            jwt_issuer: Some("configured".into()),
            ..test_config()
        };
        let token = Mint::new("user-1").issuer("other").sign(&config).unwrap();
        let claims = verify_token(&config, &token).unwrap();
        assert_eq!(claims.iss.as_deref(), Some("configured"));
    }

    #[test]
    fn tokens_without_session_claims_still_decode() {
        // A token minted before `sid`/`jti` existed has neither field.
        let config = test_config();
        let now = jiff::Timestamp::now().as_second();
        let legacy = serde_json::json!({"sub": "user-1", "iat": now, "exp": now + 60});
        let token = encode(
            &Header::new(Algorithm::HS256),
            &legacy,
            &EncodingKey::from_secret(config.jwt_secret.as_bytes()),
        )
        .unwrap();
        let claims = verify_token(&config, &token).unwrap();
        assert!(claims.sid.is_none() && claims.jti.is_none());
    }

    #[test]
    fn leeway_zero_makes_expiry_exact() {
        let exact = config::Auth {
            leeway: 0,
            ..test_config()
        };
        let token = sign(&exact, &claims_expiring(-2));
        assert!(matches!(
            verify_token(&exact, &token),
            Err(Error::TokenExpired)
        ));
        let token = sign(&exact, &claims_expiring(30));
        assert!(verify_token(&exact, &token).is_ok());
    }

    #[test]
    fn leeway_tolerates_skew_within_the_window() {
        let lenient = config::Auth {
            leeway: 10,
            ..test_config()
        };
        let token = sign(&lenient, &claims_expiring(-5));
        assert!(verify_token(&lenient, &token).is_ok());
        let token = sign(&lenient, &claims_expiring(-15));
        assert!(matches!(
            verify_token(&lenient, &token),
            Err(Error::TokenExpired)
        ));
    }

    #[test]
    fn default_leeway_matches_jsonwebtoken() {
        assert_eq!(config::Auth::default().leeway, 60);
    }

    #[test]
    fn revocation_hook_rejects_revoked_sessions() {
        let config = config::Auth {
            revocation: Some(Arc::new(Revoked("dead"))),
            ..test_config()
        };
        let dead = Mint::new("user-1").session("dead").sign(&config).unwrap();
        let live = Mint::new("user-1").session("live").sign(&config).unwrap();
        let bare = create_token(&config, "user-1").unwrap();

        assert!(matches!(
            verify_token(&config, &dead),
            Err(Error::TokenRevoked)
        ));
        assert!(verify_token(&config, &live).is_ok());
        assert!(verify_token(&config, &bare).is_ok());

        // Every extraction path consults the hook.
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", format!("Bearer {dead}").parse().unwrap());
        assert!(matches!(
            extract_user_id(&headers, &config),
            Err(Error::TokenRevoked)
        ));
        assert!(matches!(
            extract_claims(&headers, &config),
            Err(Error::TokenRevoked)
        ));
    }

    #[test]
    fn renew_keeps_the_session() {
        let config = test_config();
        let token = Mint::new("user-1").session("sid-9").sign(&config).unwrap();
        let claims = verify_token(&config, &token).unwrap();
        let renewed = verify_token(&config, &renew(&config, &claims).unwrap()).unwrap();
        assert_eq!(renewed.sid.as_deref(), Some("sid-9"));
        assert_eq!(renewed.sub, "user-1");
    }
}
