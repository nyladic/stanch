use actix_web::{get, post, HttpResponse};

#[get("/hello")]
async fn hello() -> HttpResponse { HttpResponse::Ok().finish() }

#[post("/secure")]
async fn secure(claims: Claims) -> HttpResponse { HttpResponse::Ok().finish() }
