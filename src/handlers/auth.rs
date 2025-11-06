use actix_web::{web, HttpResponse};
use validator::Validate;
use sqlx::SqlitePool;
use crate::models::user::{LoginRequest, CreateUser, AuthResponse, UserInfo};
use crate::services::auth::AuthService;
use crate::services::rbac::RbacService;
use uuid::Uuid;

pub async fn login(
    req: web::Json<LoginRequest>,
    pool: web::Data<SqlitePool>,
    auth_service: web::Data<AuthService>,
    rbac_service: web::Data<RbacService>,
) -> Result<HttpResponse, actix_web::Error> {
    let login_req = req.into_inner();
    
    // Validate input
    if let Err(errors) = login_req.validate() {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Validation failed",
            "details": errors
        })));
    }

    // Find user
    let user = sqlx::query_as::<_, crate::models::user::User>(
        "SELECT id, username, email, password_hash, is_active, created_at, updated_at 
         FROM users WHERE username = ?"
    )
    .bind(&login_req.username)
    .fetch_optional(pool.get_ref())
    .await
    .map_err(|e| {
        actix_web::error::ErrorInternalServerError(format!("Database error: {}", e))
    })?;

    let user = match user {
        Some(u) => u,
        None => {
            return Ok(HttpResponse::Unauthorized().json(serde_json::json!({
                "error": "Invalid credentials"
            })));
        }
    };

    // Verify password
    if !auth_service.verify_password(&login_req.password, &user.password_hash)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))? {
        return Ok(HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "Invalid credentials"
        })));
    }

    if !user.is_active {
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Account is inactive"
        })));
    }

    // Generate token
    let token = auth_service.generate_token(user.id, &user.username)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    // Get user roles
    let roles = rbac_service.get_user_roles(user.id)
        .await
        .unwrap_or_default();

    Ok(HttpResponse::Ok().json(AuthResponse {
        token,
        user: UserInfo {
            id: user.id,
            username: user.username,
            email: user.email,
            roles,
        },
    }))
}

pub async fn register(
    req: web::Json<CreateUser>,
    pool: web::Data<SqlitePool>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    let create_user = req.into_inner();
    
    // Validate input
    if let Err(errors) = create_user.validate() {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Validation failed",
            "details": errors
        })));
    }

    // Hash password
    let password_hash = auth_service.hash_password(&create_user.password)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    let user_id = Uuid::new_v4();
    let now = chrono::Utc::now();

    // Insert user
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, is_active, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
    .bind(user_id)
    .bind(&create_user.username)
    .bind(&create_user.email)
    .bind(&password_hash)
    .bind(true)
    .bind(now)
    .bind(now)
    .execute(pool.get_ref())
    .await
    .map_err(|e| {
        if e.to_string().contains("UNIQUE constraint") {
            actix_web::error::ErrorConflict("Username or email already exists")
        } else {
            actix_web::error::ErrorInternalServerError(format!("Database error: {}", e))
        }
    })?;

    Ok(HttpResponse::Created().json(serde_json::json!({
        "message": "User created successfully",
        "user_id": user_id
    })))
}

