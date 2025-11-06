use actix_web::{web, HttpResponse, HttpRequest};
use validator::Validate;
use crate::models::audit_log::{CreateAuditLog, AuditLogQuery};
use crate::services::audit::AuditService;
use crate::services::rbac::RbacService;
use crate::services::auth::AuthService;
use crate::middleware::rbac::require_permission;
use crate::models::permission::PERM_VIEW_LOGS;

pub async fn create_log(
    req: HttpRequest,
    log: web::Json<CreateAuditLog>,
    audit_service: web::Data<AuditService>,
    api_key_service: web::Data<crate::services::api_key::ApiKeyService>,
) -> Result<HttpResponse, actix_web::Error> {
    // Validate input
    if let Err(errors) = log.validate() {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Validation failed",
            "details": errors
        })));
    }

    // Check API key authentication
    let api_key = req.headers()
        .get("X-API-Key")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    let service_name = if let Some(key) = api_key {
        match api_key_service.verify_api_key(&key).await {
            Ok(Some(name)) => name,
            Ok(None) => {
                return Ok(HttpResponse::Unauthorized().json(serde_json::json!({
                    "error": "Invalid or inactive API key"
                })));
            }
            Err(_) => {
                return Ok(HttpResponse::InternalServerError().json(serde_json::json!({
                    "error": "Failed to verify API key"
                })));
            }
        }
    } else {
        return Ok(HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "API key required. Provide X-API-Key header"
        })));
    };

    // Extract IP and user agent from request
    let ip_address = req
        .connection_info()
        .remote_addr()
        .map(|s| s.to_string());
    
    let user_agent = req
        .headers()
        .get("user-agent")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    let mut log_entry = log.into_inner();
    // Override service_name with the one from API key for security
    log_entry.service_name = service_name;
    log_entry.ip_address = ip_address;
    log_entry.user_agent = user_agent;

    match audit_service.create_log(log_entry).await {
        Ok(log) => Ok(HttpResponse::Created().json(log)),
        Err(e) => Ok(HttpResponse::InternalServerError().json(serde_json::json!({
            "error": e.to_string()
        }))),
    }
}

pub async fn search_logs(
    req: HttpRequest,
    query: web::Query<AuditLogQuery>,
    audit_service: web::Data<AuditService>,
    rbac_service: web::Data<RbacService>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    // Check permission
    require_permission(&req, &rbac_service, &auth_service, PERM_VIEW_LOGS).await?;

    match audit_service.search_logs(query.into_inner()).await {
        Ok(logs) => Ok(HttpResponse::Ok().json(logs)),
        Err(e) => Ok(HttpResponse::InternalServerError().json(serde_json::json!({
            "error": e.to_string()
        }))),
    }
}

pub async fn get_log(
    req: HttpRequest,
    path: web::Path<uuid::Uuid>,
    audit_service: web::Data<AuditService>,
    rbac_service: web::Data<RbacService>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    // Check permission
    require_permission(&req, &rbac_service, &auth_service, PERM_VIEW_LOGS).await?;

    match audit_service.get_log_by_id(path.into_inner()).await {
        Ok(Some(log)) => Ok(HttpResponse::Ok().json(log)),
        Ok(None) => Ok(HttpResponse::NotFound().json(serde_json::json!({
            "error": "Log not found"
        }))),
        Err(e) => Ok(HttpResponse::InternalServerError().json(serde_json::json!({
            "error": e.to_string()
        }))),
    }
}

