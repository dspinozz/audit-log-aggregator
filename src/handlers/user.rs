use actix_web::{web, HttpResponse, HttpRequest};
use crate::services::rbac::RbacService;
use crate::services::auth::AuthService;
use crate::middleware::auth::extract_user_id;

pub async fn get_current_user(
    req: HttpRequest,
    pool: web::Data<sqlx::SqlitePool>,
    rbac_service: web::Data<RbacService>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    let user_id = match extract_user_id(&req, &auth_service) {
        Some(id) => id,
        None => {
            return Ok(HttpResponse::Unauthorized().json(serde_json::json!({
                "error": "Unauthorized"
            })));
        }
    };

    let user = sqlx::query_as::<_, crate::models::user::User>(
        "SELECT id, username, email, password_hash, is_active, created_at, updated_at 
         FROM users WHERE id = ?"
    )
    .bind(user_id)
    .fetch_optional(pool.get_ref())
    .await
    .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    match user {
        Some(u) => {
            let roles = rbac_service.get_user_roles(u.id).await.unwrap_or_default();
            Ok(HttpResponse::Ok().json(crate::models::user::UserInfo {
                id: u.id,
                username: u.username,
                email: u.email,
                roles,
            }))
        }
        None => Ok(HttpResponse::NotFound().json(serde_json::json!({
            "error": "User not found"
        }))),
    }
}

