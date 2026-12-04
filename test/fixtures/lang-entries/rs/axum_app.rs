use axum::{routing::get, Router};

fn app() -> Router {
    Router::new()
        .route("/open", get(open))
        .route("/me", get(me_handler)) // extractor: AuthUser
}
