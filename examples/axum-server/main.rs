use axum::{
    body::Body,
    extract::Request,
    middleware,
    response::Json,
    routing::get,
    Router,
};
use openkit403::{
    axum_middleware::{extract_user, openkit403_middleware},
    Config, InMemoryReplayStore,
};
use serde_json::json;
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};

#[tokio::main]
async fn main() {
    // Configure OpenKit403
    let mut config = Config::new(
        "https://api.example.com".to_string(),
        "example-server".to_string(),
    );
    config.replay_store = Some(Box::new(InMemoryReplayStore::new()));

    let config = Arc::new(config);

    // Create CORS layer
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any)
        .expose_headers(["WWW-Authenticate"]);

    // Build router
    let app = Router::new()
        .route("/public", get(public_handler))
        .route("/protected", get(protected_handler))
        .route_layer(middleware::from_fn_with_state(
            config.clone(),
            openkit403_middleware,
        ))
        .layer(cors);

    // Start server
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080")
        .await
        .unwrap();

    println!("Server running on http://localhost:8080");
    println!("Public endpoint: http://localhost:8080/public");
    println!("Protected endpoint: http://localhost:8080/protected");

    axum::serve(listener, app).await.unwrap();
}

async fn public_handler() -> Json<serde_json::Value> {
    Json(json!({
        "message": "This is a public endpoint"
    }))
}

async fn protected_handler(request: Request<Body>) -> Json<serde_json::Value> {
    let user = extract_user(&request).expect("User should be authenticated");

    Json(json!({
        "message": "This is a protected endpoint",
        "wallet": user.address
    }))
}