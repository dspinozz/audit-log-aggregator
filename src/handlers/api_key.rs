use actix_web::{web, HttpResponse, HttpRequest};
use uuid::Uuid;
use crate::services::api_key::ApiKeyService;
use crate::services::rbac::RbacService;
use crate::services::auth::AuthService;
use crate::middleware::rbac::require_permission;
use crate::models::permission::PERM_MANAGE_USERS;
use crate::models::api_key::CreateApiKey;

pub async fn create_api_key(
    req: HttpRequest,
    create: web::Json<CreateApiKey>,
    api_key_service: web::Data<ApiKeyService>,
    rbac_service: web::Data<RbacService>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    // Check permission
    require_permission(&req, &rbac_service, &auth_service, PERM_MANAGE_USERS).await?;

    match api_key_service.create_api_key(create.into_inner()).await {
        Ok(response) => Ok(HttpResponse::Created().json(response)),
        Err(e) => Ok(HttpResponse::InternalServerError().json(serde_json::json!({
            "error": e.to_string()
        }))),
    }
}

pub async fn list_api_keys(
    req: HttpRequest,
    api_key_service: web::Data<ApiKeyService>,
    rbac_service: web::Data<RbacService>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    // Check permission
    require_permission(&req, &rbac_service, &auth_service, PERM_MANAGE_USERS).await?;

    match api_key_service.list_api_keys().await {
        Ok(keys) => Ok(HttpResponse::Ok().json(keys)),
        Err(e) => Ok(HttpResponse::InternalServerError().json(serde_json::json!({
            "error": e.to_string()
        }))),
    }
}

pub async fn revoke_api_key(
    req: HttpRequest,
    path: web::Path<Uuid>,
    api_key_service: web::Data<ApiKeyService>,
    rbac_service: web::Data<RbacService>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    // Check permission
    require_permission(&req, &rbac_service, &auth_service, PERM_MANAGE_USERS).await?;

    match api_key_service.revoke_api_key(path.into_inner()).await {
        Ok(_) => Ok(HttpResponse::Ok().json(serde_json::json!({
            "message": "API key revoked successfully"
        }))),
        Err(e) => Ok(HttpResponse::InternalServerError().json(serde_json::json!({
            "error": e.to_string()
        }))),
    }
}

