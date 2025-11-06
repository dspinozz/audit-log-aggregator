use sqlx::SqlitePool;
use uuid::Uuid;
use anyhow::Result;
use crate::models::permission::Permission;

#[derive(Clone)]
pub struct RbacService {
    pool: SqlitePool,
}

impl RbacService {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn user_has_permission(&self, user_id: Uuid, permission: &str) -> Result<bool> {
        let result = sqlx::query_scalar::<_, bool>(
            r#"
            SELECT EXISTS(
                SELECT 1
                FROM user_roles ur
                JOIN role_permissions rp ON ur.role_id = rp.role_id
                JOIN permissions p ON rp.permission_id = p.id
                WHERE ur.user_id = ? AND p.name = ?
            )
            "#
        )
        .bind(user_id.to_string())
        .bind(permission)
        .fetch_one(&self.pool)
        .await?;

        Ok(result)
    }

    pub async fn get_user_permissions(&self, user_id: Uuid) -> Result<Vec<String>> {
        let permissions = sqlx::query_scalar::<_, String>(
            r#"
            SELECT DISTINCT p.name
            FROM user_roles ur
            JOIN role_permissions rp ON ur.role_id = rp.role_id
            JOIN permissions p ON rp.permission_id = p.id
            WHERE ur.user_id = ?
            "#
        )
        .bind(user_id.to_string())
        .fetch_all(&self.pool)
        .await?;

        Ok(permissions)
    }

    pub async fn get_user_roles(&self, user_id: Uuid) -> Result<Vec<String>> {
        let roles = sqlx::query_scalar::<_, String>(
            r#"
            SELECT r.name
            FROM user_roles ur
            JOIN roles r ON ur.role_id = r.id
            WHERE ur.user_id = ?
            "#
        )
        .bind(user_id.to_string())
        .fetch_all(&self.pool)
        .await?;

        Ok(roles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_user_has_permission() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        
        // Setup tables
        sqlx::query(
            "CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT, email TEXT, password_hash TEXT, is_active INTEGER, created_at TEXT, updated_at TEXT)"
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "CREATE TABLE roles (id TEXT PRIMARY KEY, name TEXT UNIQUE, description TEXT)"
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "CREATE TABLE permissions (id TEXT PRIMARY KEY, name TEXT UNIQUE, resource TEXT, action TEXT)"
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "CREATE TABLE user_roles (user_id TEXT, role_id TEXT, PRIMARY KEY (user_id, role_id))"
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "CREATE TABLE role_permissions (role_id TEXT, permission_id TEXT, PRIMARY KEY (role_id, permission_id))"
        )
        .execute(&pool)
        .await
        .unwrap();

        // Insert test data
        let user_id = Uuid::new_v4();
        let role_id = Uuid::new_v4();
        let permission_id = Uuid::new_v4();

        sqlx::query("INSERT INTO users (id, username, email, password_hash, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(user_id.to_string())
            .bind("testuser")
            .bind("test@example.com")
            .bind("hash")
            .bind(1)
            .bind(chrono::Utc::now())
            .bind(chrono::Utc::now())
            .execute(&pool)
            .await
            .unwrap();

        sqlx::query("INSERT INTO roles (id, name, description) VALUES (?, ?, ?)")
            .bind(role_id)
            .bind("test_role")
            .bind("Test role")
            .execute(&pool)
            .await
            .unwrap();

        sqlx::query("INSERT INTO permissions (id, name, resource, action) VALUES (?, ?, ?, ?)")
            .bind(permission_id)
            .bind("logs:view")
            .bind("logs")
            .bind("view")
            .execute(&pool)
            .await
            .unwrap();

        sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)")
            .bind(user_id.to_string())
            .bind(role_id)
            .execute(&pool)
            .await
            .unwrap();

        sqlx::query("INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)")
            .bind(role_id)
            .bind(permission_id)
            .execute(&pool)
            .await
            .unwrap();

        let service = RbacService::new(pool);

        // Test user has permission
        let has_permission = service.user_has_permission(user_id, "logs:view").await.unwrap();
        assert!(has_permission);

        // Test user doesn't have permission
        let no_permission = service.user_has_permission(user_id, "logs:delete").await.unwrap();
        assert!(!no_permission);
    }

    #[tokio::test]
    async fn test_get_user_roles() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        
        // Setup (same as above)
        sqlx::query("CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT, email TEXT, password_hash TEXT, is_active INTEGER, created_at TEXT, updated_at TEXT)")
            .execute(&pool).await.unwrap();
        sqlx::query("CREATE TABLE roles (id TEXT PRIMARY KEY, name TEXT UNIQUE, description TEXT)")
            .execute(&pool).await.unwrap();
        sqlx::query("CREATE TABLE user_roles (user_id TEXT, role_id TEXT, PRIMARY KEY (user_id, role_id))")
            .execute(&pool).await.unwrap();

        let user_id = Uuid::new_v4();
        let role_id = Uuid::new_v4();

        sqlx::query("INSERT INTO users (id, username, email, password_hash, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(user_id.to_string()).bind("testuser").bind("test@example.com").bind("hash").bind(1)
            .bind(chrono::Utc::now()).bind(chrono::Utc::now())
            .execute(&pool).await.unwrap();

        sqlx::query("INSERT INTO roles (id, name, description) VALUES (?, ?, ?)")
            .bind(role_id).bind("admin").bind("Admin role")
            .execute(&pool).await.unwrap();

        sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)")
            .bind(user_id.to_string()).bind(role_id)
            .execute(&pool).await.unwrap();

        let service = RbacService::new(pool);
        let roles = service.get_user_roles(user_id).await.unwrap();
        
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0], "admin");
    }
}
