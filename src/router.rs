//! HTTP routing with matchit.
//!
//! Provides a simple router for registering and dispatching HTTP handlers.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use serde::de::DeserializeOwned;

use crate::Result;
use crate::config::Config;
use crate::response::HttpResponse;
use hyper::Method;

/// Boxed future for async handlers.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Handler context passed to route handlers.
pub struct Context {
    /// The HTTP method.
    pub method: Method,
    /// The request URI.
    pub uri: hyper::Uri,
    /// The request headers.
    pub headers: hyper::http::HeaderMap,
    /// Route parameters (e.g., {id} from path).
    pub params: HashMap<String, String>,
    /// The request body, pre-read as bytes.
    pub body: Bytes,
    /// Database handle. Optional for modules that don't need a database.
    pub db: Option<crate::db::Handle>,
    /// Server configuration.
    pub config: Config,
    /// Unique request identifier (propagated from client or generated).
    pub request_id: uuid::Uuid,
    /// Remote address of the connecting client.
    pub remote_addr: std::net::SocketAddr,
}

impl Context {
    /// Parse the request body as JSON.
    ///
    /// When the body is non-empty, the `Content-Type` header must be
    /// `application/json` (with optional parameters like charset).
    /// Returns `415 Unsupported Media Type` on mismatch.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        if self.body.is_empty() {
            serde_json::from_value(serde_json::Value::Null)
                .map_err(|e| crate::Error::BadRequest(format!("Invalid request body: {e}")))
        } else {
            // Verify Content-Type is application/json
            let content_type = self
                .headers
                .get(hyper::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !content_type
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
            {
                return Err(crate::Error::UnsupportedMediaType {
                    expected: "application/json".to_string(),
                });
            }
            serde_json::from_slice(&self.body)
                .map_err(|e| crate::Error::BadRequest(format!("Invalid request body: {e}")))
        }
    }

    /// Get a header value by name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Return the client IP address, preferring `X-Forwarded-For` when behind
    /// a reverse proxy, falling back to the direct `remote_addr`.
    pub fn client_ip(&self) -> std::net::IpAddr {
        self.headers
            .get("X-Forwarded-For")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok())
            .unwrap_or_else(|| self.remote_addr.ip())
    }

    /// Get a route parameter by name.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name).map(|s| s.as_str())
    }

    /// Get a required route parameter, returning BadRequest if missing.
    pub fn require_param(&self, name: &str) -> Result<&str> {
        self.param(name)
            .ok_or_else(|| crate::Error::BadRequest(format!("Missing parameter: {name}")))
    }

    /// Extract user ID from Authorization header.
    /// Returns None if no valid token is present.
    pub fn user_id(&self) -> Option<String> {
        crate::auth::extract_user_id(&self.headers, self.config.auth()).ok()
    }

    /// Require authenticated user, returning Unauthorized if not present.
    pub fn require_user_id(&self) -> Result<String> {
        crate::auth::extract_user_id(&self.headers, self.config.auth())
    }

    /// The verified claims of the request's bearer token (including `sid`),
    /// or the verification error.
    pub fn require_claims(&self) -> Result<crate::auth::Claims> {
        crate::auth::extract_claims(&self.headers, self.config.auth())
    }

    /// Get the database handle if available.
    pub fn db(&self) -> Option<&crate::db::Handle> {
        self.db.as_ref()
    }

    /// Require database, returning Internal error if not configured.
    pub fn require_db(&self) -> Result<&crate::db::Handle> {
        self.db
            .as_ref()
            .ok_or_else(|| crate::Error::Internal("Database not configured".to_string()))
    }
}

/// Handler function type.
/// Takes a Context and returns a future resolving to a Response.
pub type Handler = Box<dyn Fn(Context) -> BoxFuture<'static, Result<HttpResponse>> + Send + Sync>;

/// A registered route with method-specific handlers.
struct RouteEntry {
    pattern: String,
    handlers: HashMap<Method, Handler>,
    /// Body limits, in bytes, that replace the server's default for a method.
    body_limits: HashMap<Method, usize>,
}

/// HTTP router for registering and dispatching requests.
pub struct Router {
    routes: matchit::Router<usize>,
    entries: Vec<RouteEntry>,
    path_index: HashMap<String, usize>,
    pub(crate) operations: Vec<crate::operation::Meta>,
    upgrade_routes: matchit::Router<usize>,
    upgrade_entries: Vec<(String, crate::upgrade::Handler)>,
}

impl Router {
    /// Create a new router.
    pub fn new() -> Self {
        Self {
            routes: matchit::Router::new(),
            entries: Vec::new(),
            path_index: HashMap::new(),
            operations: Vec::new(),
            upgrade_routes: matchit::Router::new(),
            upgrade_entries: Vec::new(),
        }
    }

    /// Register a handler for a method and path.
    ///
    /// # Example
    /// ```ignore
    /// router.route(Method::GET, "/api/v1/users", |ctx| Box::pin(async move {
    ///     response::ok(&["user1", "user2"])
    /// }));
    /// ```
    pub fn route<F, Fut>(&mut self, method: Method, path: &str, handler: F)
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        // Find or create route entry for this path
        let entry_idx = if let Some(&idx) = self.path_index.get(path) {
            idx
        } else {
            let idx = self.entries.len();
            self.entries.push(RouteEntry {
                pattern: path.to_owned(),
                handlers: HashMap::new(),
                body_limits: HashMap::new(),
            });
            if let Err(e) = self.routes.insert(path, idx) {
                if cfg!(debug_assertions) {
                    panic!("conflicting route pattern \"{path}\": {e}");
                }
                tracing::error!("conflicting route pattern \"{path}\": {e} — skipping");
                return;
            }
            self.path_index.insert(path.to_string(), idx);
            idx
        };

        // Add handler for this method
        let handler = Arc::new(handler);
        let boxed: Handler = Box::new(move |ctx| {
            let handler = Arc::clone(&handler);
            Box::pin(async move { handler(ctx).await })
        });
        self.entries[entry_idx].handlers.insert(method, boxed);
    }

    /// Let `method` requests to `path` carry bodies of up to `bytes`, in place
    /// of the server's 1 MiB default. The limit may be larger or smaller than
    /// the default; every other route keeps the default.
    ///
    /// # Panics
    ///
    /// In debug builds, panics if no handler is registered for `method` and
    /// `path`: register the route first.
    pub fn body_limit(&mut self, method: Method, path: &str, bytes: usize) {
        let entry = self
            .path_index
            .get(path)
            .map(|&idx| &mut self.entries[idx])
            .filter(|entry| entry.handlers.contains_key(&method));
        let Some(entry) = entry else {
            if cfg!(debug_assertions) {
                panic!("body limit for unregistered route {method} \"{path}\"");
            }
            tracing::error!("body limit for unregistered route {method} \"{path}\" — skipping");
            return;
        };
        entry.body_limits.insert(method, bytes);
    }

    /// Convenience method for GET requests.
    pub fn get<F, Fut>(&mut self, path: &str, handler: F)
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::GET, path, handler);
    }

    /// Convenience method for POST requests.
    pub fn post<F, Fut>(&mut self, path: &str, handler: F)
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::POST, path, handler);
    }

    /// Convenience method for PUT requests.
    pub fn put<F, Fut>(&mut self, path: &str, handler: F)
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::PUT, path, handler);
    }

    /// Convenience method for DELETE requests.
    pub fn delete<F, Fut>(&mut self, path: &str, handler: F)
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::DELETE, path, handler);
    }

    /// Convenience method for PATCH requests.
    pub fn patch<F, Fut>(&mut self, path: &str, handler: F)
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::PATCH, path, handler);
    }

    /// Register a WebSocket upgrade handler for a path.
    ///
    /// When a request with `Upgrade: websocket` matches this path, runway will
    /// complete the HTTP upgrade handshake (101 Switching Protocols) and call
    /// the handler with the upgraded connection.
    ///
    /// # Example
    /// ```ignore
    /// router.upgrade("/ws/{room}", |ctx, upgraded| async move {
    ///     let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
    ///         hyper_util::rt::TokioIo::new(upgraded),
    ///         tungstenite::protocol::Role::Server,
    ///         None,
    ///     ).await;
    ///     // handle websocket...
    /// });
    /// ```
    pub fn upgrade<F, Fut>(&mut self, path: &str, handler: F)
    where
        F: Fn(crate::upgrade::Context, hyper::upgrade::Upgraded) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let idx = self.upgrade_entries.len();
        self.upgrade_entries.push((
            path.to_owned(),
            Arc::new(move |ctx, upgraded| Box::pin(handler(ctx, upgraded))),
        ));
        if let Err(e) = self.upgrade_routes.insert(path, idx) {
            if cfg!(debug_assertions) {
                panic!("conflicting upgrade route pattern \"{path}\": {e}");
            }
            tracing::error!("conflicting upgrade route pattern \"{path}\": {e} — skipping");
        }
    }

    /// Register a [`Procedure`] — wires up both the HTTP handler and OpenAPI
    /// metadata in one call.
    pub fn procedure<P: crate::procedure::Procedure>(&mut self) {
        use hyper::StatusCode;

        let meta = P::meta();
        let method = meta.method.clone();
        let path = meta.path;
        let status = meta.status;

        // Register the HTTP handler
        self.route(method, path, move |ctx| async move {
            let input: P::Input = ctx.json()?;
            let output = P::handle(ctx, input).await?;
            crate::response::json(
                StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
                &output,
            )
        });

        // Collect OpenAPI metadata
        let input_schema = if std::any::TypeId::of::<P::Input>()
            == std::any::TypeId::of::<crate::procedure::Empty>()
        {
            None
        } else {
            Some(schemars::schema_for!(P::Input))
        };

        let output_schema = schemars::schema_for!(P::Output);

        self.operations.push(crate::operation::Meta {
            path: meta.path.to_string(),
            method: meta.method.to_string().to_lowercase(),
            summary: meta.summary.to_string(),
            tag: meta.tag.to_string(),
            status: meta.status,
            input_schema,
            output_schema,
        });
    }

    /// Register a GET route that serves the OpenAPI JSON spec built from all
    /// previously registered procedures.
    pub fn openapi(&mut self, path: &str, info: crate::openapi::Info) {
        let spec = crate::openapi::generate(&info, &self.operations);
        let json = serde_json::to_string(&spec).unwrap();
        self.get(path, move |_ctx| {
            let json = json.clone();
            async move {
                Ok(hyper::Response::builder()
                    .status(hyper::StatusCode::OK)
                    .header("Content-Type", "application/json")
                    .body(crate::response::Body::full(Bytes::from(json)))
                    .unwrap())
            }
        });
    }
}

impl Default for Router {
    fn default() -> Self {
        Self::new()
    }
}

/// Thread-safe router handle for use in request handling.
pub struct Handle {
    routes: matchit::Router<usize>,
    entries: Vec<RouteEntry>,
    upgrade_routes: matchit::Router<usize>,
    upgrade_entries: Vec<(String, crate::upgrade::Handler)>,
}

impl Router {
    /// Convert to a thread-safe handle for use in request handling.
    pub fn into_handle(self) -> Arc<Handle> {
        Arc::new(Handle {
            routes: self.routes,
            entries: self.entries,
            upgrade_routes: self.upgrade_routes,
            upgrade_entries: self.upgrade_entries,
        })
    }
}

/// Result of matching a request to a route.
pub enum RouteMatch<'a> {
    /// Route matched with handler.
    Matched {
        handler: &'a Handler,
        params: HashMap<String, String>,
    },
    /// Path matched but method not allowed.
    MethodNotAllowed,
    /// Path not found.
    NotFound,
}

impl Handle {
    /// Log only registered patterns. A path parameter can be a credential.
    pub(crate) fn pattern(&self, path: &str, upgrade: bool) -> &str {
        if upgrade && let Ok(route) = self.upgrade_routes.at(path) {
            return &self.upgrade_entries[*route.value].0;
        }
        self.routes
            .at(path)
            .map_or("unmatched", |route| &self.entries[*route.value].pattern)
    }

    /// Match a WebSocket upgrade request to a registered upgrade route.
    pub fn match_upgrade(
        &self,
        path: &str,
    ) -> Option<(crate::upgrade::Handler, HashMap<String, String>)> {
        match self.upgrade_routes.at(path) {
            Ok(matched) => {
                let handler = Arc::clone(&self.upgrade_entries[*matched.value].1);
                let params = matched
                    .params
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect();
                Some((handler, params))
            }
            Err(_) => None,
        }
    }

    /// The body limit registered for `method` requests to `path`, if the
    /// route has one of its own.
    pub fn body_limit(&self, method: &Method, path: &str) -> Option<usize> {
        let matched = self.routes.at(path).ok()?;
        self.entries[*matched.value]
            .body_limits
            .get(method)
            .copied()
    }

    /// Match a request to a route.
    pub fn match_route(&self, method: &Method, path: &str) -> RouteMatch<'_> {
        match self.routes.at(path) {
            Ok(matched) => {
                let entry = &self.entries[*matched.value];

                // Convert params to owned HashMap
                let params: HashMap<String, String> = matched
                    .params
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect();

                match entry.handlers.get(method) {
                    Some(handler) => RouteMatch::Matched { handler, params },
                    None => RouteMatch::MethodNotAllowed,
                }
            }
            Err(_) => RouteMatch::NotFound,
        }
    }
}
