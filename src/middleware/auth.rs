use actix_web::HttpRequest;
use crate::services::auth::AuthService;
use uuid::Uuid;

// Helper function to extract user ID from request
pub fn extract_user_id(req: &HttpRequest, auth_service: &AuthService) -> Option<Uuid> {
    let auth_header = req.headers().get("Authorization")?;
    let header_str = auth_header.to_str().ok()?;
    
    if !header_str.starts_with("Bearer ") {
        return None;
    }
    
    let token = &header_str[7..];
    let claims = auth_service.verify_token(token).ok()?;
    Uuid::parse_str(&claims.sub).ok()
}

