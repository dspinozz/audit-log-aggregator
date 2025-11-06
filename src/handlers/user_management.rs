use actix_web::{web, HttpResponse, HttpRequest};
use uuid::Uuid;
use sqlx::{SqlitePool, Row};
use chrono::Utc;
use crate::services::rbac::RbacService;
use crate::services::auth::AuthService;
use crate::middleware::rbac::require_permission;
use crate::models::permission::PERM_MANAGE_USERS;
use crate::models::user::User;

#[derive(serde::Deserialize)]
pub struct AssignRoleRequest {
    pub user_id: Uuid,
    pub role_id: Uuid,
}

#[derive(serde::Deserialize)]
pub struct RemoveRoleRequest {
    pub user_id: Uuid,
    pub role_id: Uuid,
}

pub async fn list_users(
    req: HttpRequest,
    pool: web::Data<SqlitePool>,
    rbac_service: web::Data<RbacService>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    // Check permission
    require_permission(&req, &rbac_service, &auth_service, PERM_MANAGE_USERS).await?;

    // Query users and manually construct User objects to handle SQLite type conversions
    let rows = sqlx::query(
        "SELECT id, username, email, password_hash, is_active, created_at, updated_at
         FROM users
         ORDER BY created_at DESC"
    )
    .fetch_all(pool.get_ref())
    .await
    .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    let users: Result<Vec<User>, sqlx::Error> = rows.into_iter().map(|row| {
        Ok(User {
            id: Uuid::parse_str(row.try_get::<String, _>("id")?.as_str())
                .map_err(|e| sqlx::Error::Decode(Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))))?,
            username: row.try_get("username")?,
            email: row.try_get("email")?,
            password_hash: row.try_get("password_hash")?,
            is_active: row.try_get::<i64, _>("is_active")? != 0,
            created_at: chrono::DateTime::parse_from_rfc3339(row.try_get::<String, _>("created_at")?.as_str())
                .map_err(|e| sqlx::Error::Decode(Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))))?
                .with_timezone(&Utc),
            updated_at: chrono::DateTime::parse_from_rfc3339(row.try_get::<String, _>("updated_at")?.as_str())
                .map_err(|e| sqlx::Error::Decode(Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))))?
                .with_timezone(&Utc),
        })
    }).collect();
    
    let users = users.map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    Ok(HttpResponse::Ok().json(users))
}

pub async fn assign_role(
    req: HttpRequest,
    body: web::Json<AssignRoleRequest>,
    pool: web::Data<SqlitePool>,
    rbac_service: web::Data<RbacService>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    // Check permission
    require_permission(&req, &rbac_service, &auth_service, PERM_MANAGE_USERS).await?;

    // Check if role exists
    let role_exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM roles WHERE id = ?)"
    )
    .bind(body.role_id.to_string())
    .fetch_one(pool.get_ref())
    .await
    .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    if !role_exists {
        return Ok(HttpResponse::NotFound().json(serde_json::json!({
            "error": "Role not found"
        })));
    }

    // Assign role
    sqlx::query(
        "INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)"
    )
    .bind(body.user_id.to_string())
    .bind(body.role_id.to_string())
    .execute(pool.get_ref())
    .await
    .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "message": "Role assigned successfully"
    })))
}

pub async fn remove_role(
    req: HttpRequest,
    body: web::Json<RemoveRoleRequest>,
    pool: web::Data<SqlitePool>,
    rbac_service: web::Data<RbacService>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    // Check permission
    require_permission(&req, &rbac_service, &auth_service, PERM_MANAGE_USERS).await?;

    sqlx::query(
        "DELETE FROM user_roles WHERE user_id = ? AND role_id = ?"
    )
    .bind(body.user_id.to_string())
    .bind(body.role_id.to_string())
    .execute(pool.get_ref())
    .await
    .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "message": "Role removed successfully"
    })))
}

pub async fn update_user_status(
    req: HttpRequest,
    path: web::Path<Uuid>,
    pool: web::Data<SqlitePool>,
    rbac_service: web::Data<RbacService>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    // Check permission
    require_permission(&req, &rbac_service, &auth_service, PERM_MANAGE_USERS).await?;

    let user_id = path.into_inner();
    
    // Toggle user active status
    sqlx::query(
        "UPDATE users SET is_active = NOT is_active, updated_at = ? WHERE id = ?"
    )
    .bind(chrono::Utc::now())
    .bind(user_id.to_string())
    .execute(pool.get_ref())
    .await
    .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "message": "User status updated successfully"
    })))
}

