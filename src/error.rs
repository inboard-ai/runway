//! Error types with HTTP status code mapping.

use hyper::StatusCode;

mod cause;
pub use cause::Cause;

/// Error type for runway operations.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    // Auth errors
    #[error("Unauthorized")]
    Unauthorized,

    #[error("Invalid credentials")]
    InvalidCredentials,

    #[error("Token expired")]
    TokenExpired,

    /// A bearer token was presented but is malformed or badly signed, or
    /// fails the issuer or audience checks.
    #[error("Invalid token")]
    InvalidToken,

    /// A bearer token verified but the application's revocation hook rejected
    /// it, for example because its session was revoked.
    #[error("Token revoked")]
    TokenRevoked,

    #[error("Forbidden: cannot {action} {resource}")]
    Forbidden { resource: String, action: String },

    // Data errors
    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Bad request: {0}")]
    BadRequest(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("Unsupported media type: expected {expected}")]
    UnsupportedMediaType { expected: String },

    #[error("Too many requests, retry after {retry_after}s")]
    TooManyRequests { retry_after: u64 },

    #[error("Service unavailable: {0}")]
    ServiceUnavailable(String),

    #[error("Gateway timeout: {0}")]
    GatewayTimeout(String),

    // Config errors
    #[error("Configuration error: {0}")]
    Config(String),

    // System errors
    #[error("Invalid address: {0}")]
    AddrParse(#[from] std::net::AddrParseError),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Database error: {0}")]
    Database(#[from] concourse_db::Error),

    #[error("JWT error: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),

    #[error("Internal error: {0}")]
    Internal(String),
}

impl Error {
    /// Map error to HTTP status code.
    pub fn status_code(&self) -> StatusCode {
        match self {
            // Auth errors -> 401/403
            Error::Unauthorized
            | Error::InvalidCredentials
            | Error::TokenExpired
            | Error::InvalidToken
            | Error::TokenRevoked => StatusCode::UNAUTHORIZED,
            Error::Forbidden { .. } => StatusCode::FORBIDDEN,

            // Data errors -> 4xx
            Error::NotFound(_) => StatusCode::NOT_FOUND,
            Error::BadRequest(_) | Error::AddrParse(_) => StatusCode::BAD_REQUEST,
            Error::Conflict(_) => StatusCode::CONFLICT,
            Error::UnsupportedMediaType { .. } => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Error::TooManyRequests { .. } => StatusCode::TOO_MANY_REQUESTS,
            Error::ServiceUnavailable(_) | Error::Database(concourse_db::Error::Busy) => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Error::GatewayTimeout(_) => StatusCode::GATEWAY_TIMEOUT,

            // Config errors -> 500 (shouldn't happen at runtime)
            Error::Config(_) => StatusCode::INTERNAL_SERVER_ERROR,

            // System errors -> 500
            Error::Io(_)
            | Error::Json(_)
            | Error::Database(_)
            | Error::Jwt(_)
            | Error::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// The RFC 6750 `WWW-Authenticate` challenge for this error, if any.
    ///
    /// A request without credentials gets a bare `Bearer` challenge; a
    /// presented token that is expired, invalid or revoked gets
    /// `error="invalid_token"`, which tells a client to refresh and retry.
    pub fn challenge(&self) -> Option<&'static str> {
        match self {
            Error::Unauthorized => Some("Bearer"),
            Error::TokenExpired => {
                Some(r#"Bearer error="invalid_token", error_description="expired""#)
            }
            Error::TokenRevoked => {
                Some(r#"Bearer error="invalid_token", error_description="revoked""#)
            }
            Error::InvalidToken => Some(r#"Bearer error="invalid_token""#),
            _ => None,
        }
    }

    /// Convert error into HTTP response.
    pub fn into_response(self) -> crate::response::HttpResponse {
        let status = self.status_code();
        let challenge = self.challenge();
        let busy = matches!(self, Error::Database(concourse_db::Error::Busy));
        let message = if busy {
            "database_busy".to_string()
        } else if status.is_server_error() {
            "Internal server error".to_string()
        } else {
            self.to_string()
        };
        let body = serde_json::json!({
            "error": message
        });

        let mut builder = hyper::Response::builder()
            .status(status)
            .header("Content-Type", "application/json");
        if busy {
            builder = builder.header(hyper::header::RETRY_AFTER, "1");
        }
        if let Some(challenge) = challenge {
            builder = builder.header("WWW-Authenticate", challenge);
        }
        let response = builder
            .body(crate::response::Body::full(bytes::Bytes::from(
                body.to_string(),
            )))
            .expect("static error response");
        Cause::from(&self).attach(response)
    }
}

/// Result type alias using runway's Error.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::Error;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn definite_database_busy_returns_a_retryable_machine_readable_response() {
        let response = Error::from(concourse_db::Error::Busy).into_response();
        assert_eq!(response.status(), hyper::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[hyper::header::RETRY_AFTER], "1");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body, serde_json::json!({"error": "database_busy"}));
    }
}
