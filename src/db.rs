//! Database connection abstraction.
//!
//! Re-exports `concourse_db::Handle` as the shared database type across
//! the ecosystem. Provides a `connect()` function that builds the handle
//! from a URL string.

use libsql::Builder;

pub use concourse_db::{Connection, Database, Error as DbError, Handle, Row, Rows, Value, params};

/// Connect to the database.
///
/// # URL formats
/// - Local file: `mydata.db`, `file:path/to/db.sqlite`, `sqlite://path`
/// - In-memory: `:memory:`
/// - Remote Turso: `libsql://your-db.turso.io` (requires `TURSO_AUTH_TOKEN` env var)
pub async fn connect(url: &str) -> crate::Result<Handle> {
    if url.starts_with("libsql://") || url.starts_with("https://") {
        let token = std::env::var("TURSO_AUTH_TOKEN").map_err(|_| {
            crate::Error::Internal("TURSO_AUTH_TOKEN not set for remote database".into())
        })?;
        let db = Builder::new_remote(url.to_string(), token)
            .build()
            .await
            .map_err(concourse_db::Error::from)?;
        Ok(Handle::new(db))
    } else {
        let path = url
            .strip_prefix("sqlite://")
            .or_else(|| url.strip_prefix("file:"))
            .unwrap_or(url);
        Ok(Handle::open_local(path).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn all_local_url_spellings_open_the_same_wal_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("main.db");
        for prefix in ["", "file:", "sqlite://"] {
            let db = connect(&format!("{prefix}{}", path.display()))
                .await
                .unwrap();
            let conn = db.connect().unwrap();
            let mut mode = conn.query("PRAGMA journal_mode", &[]).await.unwrap();
            assert_eq!(
                mode.next()
                    .await
                    .unwrap()
                    .unwrap()
                    .get::<String>(0)
                    .unwrap(),
                "wal"
            );
        }
        let db = connect(":memory:").await.unwrap();
        let conn = db.connect().unwrap();
        let mut mode = conn.query("PRAGMA journal_mode", &[]).await.unwrap();
        assert_eq!(
            mode.next()
                .await
                .unwrap()
                .unwrap()
                .get::<String>(0)
                .unwrap(),
            "memory"
        );
    }
}
