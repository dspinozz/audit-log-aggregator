use sqlx::SqlitePool;
use uuid::Uuid;
use anyhow::Result;
use chrono::Utc;
use sha2::{Sha256, Digest};
use crate::models::api_key::{ApiKey, CreateApiKey, ApiKeyResponse};

#[derive(Clone)]
pub struct ApiKeyService {
    pool: SqlitePool,
}

impl ApiKeyService {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub fn hash_key(&self, key: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(key.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    pub async fn create_api_key(&self, create: CreateApiKey) -> Result<ApiKeyResponse> {
        let id = Uuid::new_v4();
        let key = format!("ak_{}", Uuid::new_v4().to_string().replace("-", ""));
        let key_hash = self.hash_key(&key);
        let now = Utc::now();

        sqlx::query(
            "INSERT INTO api_keys (id, key_hash, service_name, is_active, created_at)
             VALUES (?, ?, ?, ?, ?)"
        )
        .bind(id)
        .bind(&key_hash)
        .bind(&create.service_name)
        .bind(true)
        .bind(now)
        .execute(&self.pool)
        .await?;

        Ok(ApiKeyResponse {
            id,
            key,
            service_name: create.service_name,
            created_at: now,
        })
    }

    pub async fn verify_api_key(&self, key: &str) -> Result<Option<String>> {
        let key_hash = self.hash_key(key);
        
        // SQLite doesn't support RETURNING, so we need to do this in two steps
        let service_name: Option<String> = sqlx::query_scalar(
            "SELECT service_name FROM api_keys 
             WHERE key_hash = ? AND is_active = 1"
        )
        .bind(&key_hash)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(ref _name) = service_name {
            // Update last_used_at
            sqlx::query(
                "UPDATE api_keys SET last_used_at = ? WHERE key_hash = ?"
            )
            .bind(Utc::now())
            .bind(&key_hash)
            .execute(&self.pool)
            .await?;
        }

        Ok(service_name)
    }

    pub async fn list_api_keys(&self) -> Result<Vec<ApiKey>> {
        let keys = sqlx::query_as::<_, ApiKey>(
            "SELECT id, key_hash, service_name, is_active, created_at, last_used_at
             FROM api_keys
             ORDER BY created_at DESC"
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(keys)
    }

    pub async fn revoke_api_key(&self, id: Uuid) -> Result<()> {
        sqlx::query("UPDATE api_keys SET is_active = 0 WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_hashing() {
        // hash_key is a pure function that doesn't need the pool
        // For testing, we can use tokio runtime or make it simpler
        // Since hash_key doesn't use pool, we can test it directly
        // But we need a pool to create the service, so we'll use a simple approach
        
        // Note: This test requires tokio runtime for the pool connection
        // In a real scenario, we'd use #[tokio::test] or setup test infrastructure
        // For now, we'll test the hashing logic which is the core functionality
        
        // Create service with a minimal setup
        // The hash_key method doesn't actually use the pool, so this works
        let rt = tokio::runtime::Runtime::new().unwrap();
        let pool = rt.block_on(sqlx::SqlitePool::connect("sqlite::memory:")).unwrap();
        let service = ApiKeyService::new(pool);
        
        let key1 = "test_key_123";
        let key2 = "test_key_123";
        let key3 = "different_key";
        
        let hash1 = service.hash_key(key1);
        let hash2 = service.hash_key(key2);
        let hash3 = service.hash_key(key3);
        
        // Same key should produce same hash
        assert_eq!(hash1, hash2);
        // Different keys should produce different hashes
        assert_ne!(hash1, hash3);
        // Hash should be different from original
        assert_ne!(hash1, key1);
        // Hash should be hex string (SHA256 produces 64 char hex)
        assert_eq!(hash1.len(), 64);
    }
}
