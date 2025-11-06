use actix_web::{web, App, HttpServer, middleware::Logger, HttpResponse};
use actix_cors::Cors;
use sqlx::SqlitePool;

use audit_log_aggregator::config::Config;
use audit_log_aggregator::services::database::create_pool;
use audit_log_aggregator::services::auth::AuthService;
use audit_log_aggregator::services::rbac::RbacService;
use audit_log_aggregator::services::audit::AuditService;
use audit_log_aggregator::services::compliance::ComplianceService;

pub async fn health_check(pool: web::Data<SqlitePool>) -> HttpResponse {
    // Check database connectivity
    match sqlx::query("SELECT 1").execute(pool.get_ref()).await {
        Ok(_) => HttpResponse::Ok().json(serde_json::json!({
            "status": "healthy",
            "database": "connected",
            "timestamp": chrono::Utc::now().to_rfc3339()
        })),
        Err(e) => HttpResponse::ServiceUnavailable().json(serde_json::json!({
            "status": "unhealthy",
            "database": "disconnected",
            "error": e.to_string(),
            "timestamp": chrono::Utc::now().to_rfc3339()
        }))
    }
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Load configuration
    let config = Config::from_env();
    
    // Initialize logger
    env_logger::init_from_env(env_logger::Env::new().default_filter_or(&config.log_level));

    // Create database pool
    let pool = match create_pool(&config).await {
        Ok(pool) => pool,
        Err(e) => {
            log::error!("Failed to create database pool: {}", e);
            eprintln!("ERROR: Failed to connect to database: {}", e);
            eprintln!("Please check your DATABASE_URL environment variable");
            std::process::exit(1);
        }
    };

    // Run migrations
    if let Err(e) = audit_log_aggregator::services::database::run_migrations(&pool).await {
        log::error!("Failed to run migrations: {}", e);
        eprintln!("ERROR: Failed to run database migrations: {}", e);
        std::process::exit(1);
    }

    // Initialize services
    let auth_service = web::Data::new(AuthService::new(config.jwt_secret.clone()));
    let rbac_service = web::Data::new(RbacService::new(pool.clone()));
    let audit_service = web::Data::new(AuditService::new(pool.clone()));
    let compliance_service = web::Data::new(ComplianceService::new(pool.clone()));
    let api_key_service = web::Data::new(audit_log_aggregator::services::api_key::ApiKeyService::new(pool.clone()));

    log::info!("Starting server on {}:{}", config.server_host, config.server_port);

    // Start HTTP server
    HttpServer::new(move || {
        let cors = Cors::default()
            .allow_any_origin()
            .allow_any_method()
            .allow_any_header()
            .max_age(3600);

        // Rate limiting configuration - temporarily disabled due to API changes
        // TODO: Re-enable rate limiting with correct API
        // let rate_limiter = actix_governor::GovernorConfigBuilder::default()
        //     .per_second(10) // 10 requests per second
        //     .burst_size(20) // Allow bursts up to 20 requests
        //     .finish();

        let mut app_builder = App::new()
            .wrap(cors)
            .wrap(Logger::default());
        
        // Rate limiting temporarily disabled
        // if let Some(limiter) = rate_limiter {
        //     app_builder = app_builder.wrap(actix_governor::GovernorMiddleware::new(limiter));
        // }
        
        app_builder
            .app_data(web::Data::new(pool.clone()))
            .app_data(auth_service.clone())
            .app_data(rbac_service.clone())
            .app_data(audit_service.clone())
            .app_data(compliance_service.clone())
            .app_data(api_key_service.clone())
            // Public routes
            .route("/api/auth/login", web::post().to(audit_log_aggregator::handlers::auth::login))
            .route("/api/auth/register", web::post().to(audit_log_aggregator::handlers::auth::register))
            // Log ingestion (requires API key)
            .route("/api/logs", web::post().to(audit_log_aggregator::handlers::audit::create_log))
            // API key management (requires authentication)
            .route("/api/api-keys", web::post().to(audit_log_aggregator::handlers::api_key::create_api_key))
            .route("/api/api-keys", web::get().to(audit_log_aggregator::handlers::api_key::list_api_keys))
            .route("/api/api-keys/{id}/revoke", web::post().to(audit_log_aggregator::handlers::api_key::revoke_api_key))
            // User management (requires authentication)
            .route("/api/users", web::get().to(audit_log_aggregator::handlers::user_management::list_users))
            .route("/api/users/assign-role", web::post().to(audit_log_aggregator::handlers::user_management::assign_role))
            .route("/api/users/remove-role", web::post().to(audit_log_aggregator::handlers::user_management::remove_role))
            .route("/api/users/{id}/toggle-status", web::post().to(audit_log_aggregator::handlers::user_management::update_user_status))
            // Protected routes (require authentication)
            .route("/api/logs/search", web::get().to(audit_log_aggregator::handlers::audit::search_logs))
            .route("/api/logs/{id}", web::get().to(audit_log_aggregator::handlers::audit::get_log))
            .route("/api/compliance/report", web::get().to(audit_log_aggregator::handlers::compliance::generate_report))
            .route("/api/export/csv", web::get().to(audit_log_aggregator::handlers::export::export_csv))
            .route("/api/export/pdf", web::get().to(audit_log_aggregator::handlers::export::export_pdf))
            .route("/api/user/me", web::get().to(audit_log_aggregator::handlers::user::get_current_user))
            .route("/api/health", web::get().to(health_check))
    })
    .bind(format!("{}:{}", config.server_host, config.server_port))?
    .run()
    .await
}

