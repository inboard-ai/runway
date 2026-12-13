use crate::Error;
use crate::response::HttpResponse;

/// A server diagnostic. Only fixed labels and numeric codes belong in the log.
#[derive(Debug, Clone, Copy)]
pub struct Cause {
    pub(crate) kind: &'static str,
    pub(crate) code: Option<i32>,
}

impl Cause {
    pub fn new(kind: &'static str) -> Self {
        Self { kind, code: None }
    }

    /// Attach the cause to a custom error response without changing its wire format.
    pub fn attach(self, mut response: HttpResponse) -> HttpResponse {
        response.extensions_mut().insert(self);
        response
    }
}

impl From<&Error> for Cause {
    fn from(error: &Error) -> Self {
        match error {
            Error::Database(db) => Self::from(db),
            Error::Io(e) => Self {
                kind: "io",
                code: e.raw_os_error(),
            },
            Error::Json(_) => Self::new("json"),
            Error::Jwt(_) => Self::new("jwt"),
            Error::Internal(_) => Self::new("internal"),
            Error::Config(_) => Self::new("configuration"),
            Error::ServiceUnavailable(_) => Self::new("service_unavailable"),
            Error::GatewayTimeout(_) => Self::new("gateway_timeout"),
            Error::TooManyRequests { .. } => Self::new("rate_limit"),
            Error::Unauthorized => Self::new("unauthorized"),
            Error::InvalidCredentials => Self::new("invalid_credentials"),
            Error::TokenExpired => Self::new("token_expired"),
            Error::InvalidToken => Self::new("invalid_token"),
            Error::TokenRevoked => Self::new("token_revoked"),
            Error::Forbidden { .. } => Self::new("forbidden"),
            Error::NotFound(_) => Self::new("not_found"),
            Error::BadRequest(_) | Error::AddrParse(_) => Self::new("bad_request"),
            Error::Conflict(_) => Self::new("conflict"),
            Error::UnsupportedMediaType { .. } => Self::new("unsupported_media_type"),
        }
    }
}

impl From<&concourse_db::Error> for Cause {
    fn from(error: &concourse_db::Error) -> Self {
        match error {
            concourse_db::Error::Busy => Self::new("database_busy"),
            concourse_db::Error::LocalPath(e) => Self {
                kind: "database_path",
                code: e.raw_os_error(),
            },
            concourse_db::Error::JournalMode(_) => Self::new("journal_mode"),
            concourse_db::Error::ColumnType { .. } => Self::new("column_type"),
            concourse_db::Error::Libsql(e) => match e {
                libsql::Error::SqliteFailure(code, _)
                | libsql::Error::RemoteSqliteFailure(_, code, _) => Self {
                    kind: "sqlite",
                    code: Some(*code),
                },
                libsql::Error::ConnectionFailed(_) => Self::new("database_connection"),
                libsql::Error::QueryReturnedNoRows => Self::new("no_rows"),
                libsql::Error::Sqlite3SyntaxError(..) => Self::new("sql_syntax"),
                libsql::Error::NullValue => Self::new("null_value"),
                libsql::Error::InvalidColumnName(_)
                | libsql::Error::ColumnNotFound(_)
                | libsql::Error::InvalidColumnIndex => Self::new("missing_column"),
                libsql::Error::InvalidColumnType => Self::new("column_type"),
                libsql::Error::ToSqlConversionFailure(_) => Self::new("sql_conversion"),
                libsql::Error::Sqlite3ParserError(_) => Self::new("sql_parser"),
                _ => Self::new("libsql"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn database_diagnostics_are_server_only() {
        use http_body_util::BodyExt;
        let error = libsql::Error::SqliteFailure(1811, "sensitive sql".into());
        let response = Error::from(concourse_db::Error::from(error)).into_response();
        let cause = response.extensions().get::<Cause>().unwrap();
        assert_eq!(cause.kind, "sqlite");
        assert_eq!(cause.code, Some(1811));
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], br#"{"error":"Internal server error"}"#);
    }
}
