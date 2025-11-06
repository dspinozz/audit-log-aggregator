use actix_web::{HttpRequest, Error as ActixError};
use crate::services::rbac::RbacService;
use crate::services::auth::AuthService;
use crate::middleware::auth::extract_user_id;
use uuid::Uuid;

pub async fn require_permission(
    req: &HttpRequest,
    rbac_service: &RbacService,
    auth_service: &AuthService,
    permission: &str,
) -> Result<Uuid, ActixError> {
    let user_id = match extract_user_id(req, auth_service) {
        Some(id) => id,
        None => return Err(actix_web::error::ErrorUnauthorized("Unauthorized")),
    };

    match rbac_service.user_has_permission(user_id, permission).await {
        Ok(true) => Ok(user_id),
        Ok(false) => Err(actix_web::error::ErrorForbidden("Forbidden: insufficient permissions")),
        Err(e) => Err(actix_web::error::ErrorInternalServerError(format!("Internal server error: {}", e))),
    }
}

