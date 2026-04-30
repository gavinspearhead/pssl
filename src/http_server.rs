use crate::config::Config;
use crate::statistics::Statistics;
use crate::version::VERSION;
use actix_web::{web, App, HttpResponse, HttpServer, Responder};
use log::debug;
use parking_lot::Mutex;
use std::sync::Arc;
use chrono::{DateTime, Utc};

async fn get_version() -> impl Responder {
    HttpResponse::Ok().json(VERSION)
}
async fn get_client_tls_versions(stats: web::Data<Arc<Mutex<Statistics>>>) -> impl Responder {
    // 1. We lock and only clone the specific field we need
    // 2. We use a block to ensure the lock is dropped as soon as possible
    let tls_versions = stats.lock().client_tls_versions.clone();

    // The lock is now released, and we only cloned one HashMap instead of the whole struct
    HttpResponse::Ok().json(tls_versions)
}
// Assuming you switch to parking_lot or handle the Result of std::sync::Mutex
async fn get_tls_versions(stats: web::Data<Arc<Mutex<Statistics>>>) -> impl Responder {
    // 1. We lock and only clone the specific field we need
    // 2. We use a block to ensure the lock is dropped as soon as possible
    let tls_versions = stats.lock().tls_versions.clone();
    // The lock is now released, and we only cloned one HashMap instead of the whole struct
    HttpResponse::Ok().json(tls_versions)
}
async fn get_possible_ciphers(stats: web::Data<Arc<Mutex<Statistics>>>) -> impl Responder {
    // Lock, clone only what we need, and drop the lock immediately
    let client_ciphers = stats.lock().client_ciphers.clone();

    HttpResponse::Ok().json(client_ciphers)
}
async fn get_signature_algorithms(stats: web::Data<Arc<Mutex<Statistics>>>) -> impl Responder {
    let signature_algorithms = { stats.lock().signature_algorithms.clone() }; // Lock is released here

    HttpResponse::Ok().json(signature_algorithms)
}
async fn get_curves(stats: web::Data<Arc<Mutex<Statistics>>>) -> impl Responder {
    // Lock, clone only what's needed, and drop the lock immediately
    let curves = stats.lock().curves.clone();

    //debug!("{:?}", &curves);
    HttpResponse::Ok().json(curves)
}

async fn get_stats(stats: web::Data<Arc<Mutex<Statistics>>>) -> impl Responder {
    let stats_data = stats.lock().clone();
    HttpResponse::Ok().json(stats_data)
}

async fn get_destinations(stats: web::Data<Arc<Mutex<Statistics>>>) -> impl Responder {
    // 1. Lock only to extract the data we need
    let destinations = stats.lock().destinations.clone();

    // 3. Serialize the cloned field into the response
    HttpResponse::Ok().json(destinations)
}
async fn get_config(config: web::Data<Config>) -> impl Responder {
    let mut config_copy = config.get_ref().clone();
    if !config_copy.dbpassword.is_empty() {
        "****".clone_into(&mut config_copy.dbpassword);
    }
    HttpResponse::Ok().json(&config_copy)
}

async fn get_uptime(start_time: web::Data<DateTime<Utc>>) -> impl Responder {
    let uptime = Utc::now().signed_duration_since(**start_time.clone());
    let days = uptime.num_days();
    let hours = uptime.num_hours() % 24;
    let minutes = uptime.num_minutes() % 60;
    let seconds = uptime.num_seconds() % 60;
    let uptime_str = format!("{} days, {} hours, {} minutes, {} seconds", days, hours, minutes, seconds);
    HttpResponse::Ok().json(uptime_str)
}

async fn get_endpoints() -> impl Responder {
    let endpoints = vec![
        "/",
        "/ciphers",
        "/client_tls_versions",
        "/config",
        "/curves",
        "/destinations",
        "/signatures",
        "/stats",
        "/tls_versions",
        "/uptime",
        "/version",
    ];
    HttpResponse::Ok().json(endpoints)
}
#[actix_web::main]
pub(crate) async fn listen(stats: &Arc<Mutex<Statistics>>, config: &Config, start_time: DateTime<Utc>) -> std::io::Result<()> {
    if config.http_server.is_empty() || config.http_port == 0 {
        return Ok(());
    }
    debug!("Listening on {}:{}", config.http_server, config.http_port);
    let config_cloned = config.clone(); // Create a fully owned copy
    let stats_clone = Arc::clone(stats);

    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(stats_clone.clone())) // Share statistics across handlers
            .app_data(web::Data::new(config_cloned.clone())) // Create new Data wrapper on each call
            .app_data(web::Data::new(start_time.clone())) // Create new Data wrapper on each call
            .route("/signatures", web::get().to(get_signature_algorithms))
            .route("/curves", web::get().to(get_curves))
            .route("/ciphers", web::get().to(get_possible_ciphers))
            .route("/stats", web::get().to(get_stats))
            .route("/tls_versions", web::get().to(get_tls_versions))
            .route(
                "/client_tls_versions",
                web::get().to(get_client_tls_versions),
            )
            .route("/destinations", web::get().to(get_destinations))
            .route("/config", web::get().to(get_config))
            .route("/version", web::get().to(get_version))
            .route("/uptime", web::get().to(get_uptime))
            .route("/", web::get().to(get_endpoints))
    })
    .bind(format!("{}:{}", config.http_server, config.http_port))?
    .run()
    .await
}
