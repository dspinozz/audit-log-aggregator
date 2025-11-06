use sqlx::{SqlitePool, sqlite::SqlitePoolOptions};
use anyhow::Result;
use crate::config::Config;

pub async fn create_pool(config: &Config) -> Result<SqlitePool> {
    let pool = SqlitePoolOptions::new()
        .max_connections(10)
        .connect(&config.database_url)
        .await?;
    
    Ok(pool)
}

pub async fn run_migrations(pool: &SqlitePool) -> Result<()> {
    // Run migrations from the migrations directory
    sqlx::migrate!("./migrations")
        .run(pool)
        .await?;
    Ok(())
}

