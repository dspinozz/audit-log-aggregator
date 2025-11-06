use sqlx::SqlitePool;
use uuid::Uuid;
use audit_log_aggregator::services::database;
use audit_log_aggregator::services::auth::AuthService;
use audit_log_aggregator::services::rbac::RbacService;

pub async fn setup_test_db() -> SqlitePool {
    let pool = SqlitePool::connect("sqlite::memory:")
        .await
        .expect("Failed to create test database");
    
    // Enable foreign keys for SQLite
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&pool)
        .await
        .expect("Failed to enable foreign keys");
    
    // Run migrations
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Failed to run migrations");
    
    pool
}

pub async fn cleanup_test_db(pool: SqlitePool) {
    pool.close().await;
}

/// Create a test user and return user ID and token
pub async fn create_test_user_with_token(
    pool: &SqlitePool,
    auth_service: &AuthService,
    username: &str,
    email: &str,
    password: &str,
) -> (Uuid, String) {
    let user_id = Uuid::new_v4();
    let password_hash = auth_service.hash_password(password).unwrap();
    let now = chrono::Utc::now();

    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, is_active, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
    .bind(user_id.to_string())
    .bind(username)
    .bind(email)
    .bind(password_hash)
    .bind(true)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await
    .unwrap();

    let token = auth_service.generate_token(user_id, username).unwrap();
    (user_id, token)
}

/// Assign admin role to a user
/// Note: Migrations should already create the admin role and permissions
pub async fn assign_admin_role(pool: &SqlitePool, user_id: Uuid) {
    // Get admin role ID (from migrations)
    let admin_role_id = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
    
    // Verify the role exists (migrations should create it)
    let role_exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM roles WHERE id = ?)")
        .bind(admin_role_id.to_string())
        .fetch_one(pool)
        .await
        .unwrap_or(false);
    
    if !role_exists {
        // Create the admin role if it doesn't exist (shouldn't happen if migrations ran)
        sqlx::query("INSERT INTO roles (id, name, description) VALUES (?, ?, ?)")
            .bind(admin_role_id.to_string())
            .bind("admin")
            .bind("Administrator with full access")
            .execute(pool)
            .await
            .unwrap();
    }
    
    // Assign the role to the user
    sqlx::query("INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)")
        .bind(user_id.to_string())
        .bind(admin_role_id.to_string())
        .execute(pool)
        .await
        .unwrap();
}

/// Create an admin user with token
pub async fn create_admin_user(
    pool: &SqlitePool,
    auth_service: &AuthService,
) -> (Uuid, String) {
    let (user_id, token) = create_test_user_with_token(
        pool,
        auth_service,
        "admin",
        "admin@test.com",
        "admin123",
    ).await;
    
    assign_admin_role(pool, user_id).await;
    (user_id, token)
}

