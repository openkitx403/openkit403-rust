use actix_web::{
    get, middleware::Logger, web, App, HttpRequest, HttpResponse, HttpServer, Responder,
};
use openkit403::{actix_middleware::OpenKit403User, Config, InMemoryReplayStore};
use serde_json::json;
use std::sync::Arc;

#[get("/public")]
async fn public_handler() -> impl Responder {
    HttpResponse::Ok().json(json!({
        "message": "This is a public endpoint"
    }))
}

#[get("/protected")]
async fn protected_handler(req: HttpRequest) -> impl Responder {
    let user = req
        .extensions()
        .get::<OpenKit403User>()
        .expect("User should be authenticated");

    HttpResponse::Ok().json(json!({
        "message": "This is a protected endpoint",
        "wallet": user.address
    }))
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::new().default_filter_or("info"));

    // Configure OpenKit403
    let mut config = Config::new(
        "https://api.example.com".to_string(),
        "example-server".to_string(),
    );
    config.replay_store = Some(Box::new(InMemoryReplayStore::new()));

    let config = Arc::new(config);

    println!("Server running on http://localhost:8080");
    println!("Public endpoint: http://localhost:8080/public");
    println!("Protected endpoint: http://localhost:8080/protected");

    HttpServer::new(move || {
        App::new()
            .wrap(Logger::default())
            .app_data(web::Data::new(config.clone()))
            .service(public_handler)
            .service(
                web::scope("")
                    .wrap_fn(|req, srv| {
                        let config = req
                            .app_data::<web::Data<Arc<Config>>>()
                            .unwrap()
                            .get_ref()
                            .clone();
                        
                        async move {
                            openkit403::actix_middleware::openkit403_middleware(
                                req,
                                actix_web_lab::middleware::Next::new(srv),
                                config,
                            )
                            .await
                        }
                    })
                    .service(protected_handler),
            )
    })
    .bind(("127.0.0.1", 8080))?
    .run()
    .await
}