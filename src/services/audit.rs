use sqlx::SqlitePool;
use sqlx::Row;
use uuid::Uuid;
use anyhow::Result;
use chrono::Utc;
use crate::models::audit_log::{AuditLog, CreateAuditLog, AuditLogQuery};

#[derive(Clone)]
pub struct AuditService {
    pool: SqlitePool,
}

impl AuditService {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn create_log(&self, log: CreateAuditLog) -> Result<AuditLog> {
        let id = Uuid::new_v4();
        let now = Utc::now();

        sqlx::query(
            r#"
            INSERT INTO audit_logs (
                id, service_name, event_type, user_id, resource_type,
                resource_id, action, ip_address, user_agent, metadata,
                severity, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#
        )
        .bind(id)
        .bind(&log.service_name)
        .bind(&log.event_type)
        .bind(&log.user_id)
        .bind(&log.resource_type)
        .bind(&log.resource_id)
        .bind(&log.action)
        .bind(&log.ip_address)
        .bind(&log.user_agent)
        .bind(&log.metadata.as_ref().and_then(|v| serde_json::to_string(v).ok()))
        .bind(&log.severity)
        .bind(now)
        .execute(&self.pool)
        .await?;

        Ok(AuditLog {
            id,
            service_name: log.service_name,
            event_type: log.event_type,
            user_id: log.user_id,
            resource_type: log.resource_type,
            resource_id: log.resource_id,
            action: log.action,
            ip_address: log.ip_address,
            user_agent: log.user_agent,
            metadata: log.metadata,
            severity: log.severity,
            created_at: now,
        })
    }

    pub async fn search_logs(&self, query: AuditLogQuery) -> Result<Vec<AuditLog>> {
        // Simplified approach: fetch all matching logs and filter in memory
        // For production with large datasets, use proper parameterized queries
        let mut sql = String::from(
            "SELECT id, service_name, event_type, user_id, resource_type, 
             resource_id, action, ip_address, user_agent, metadata, severity, created_at
             FROM audit_logs WHERE 1=1"
        );
        
        // Build WHERE conditions
        if query.service_name.is_some() {
            sql.push_str(" AND service_name = ?");
        }
        if query.event_type.is_some() {
            sql.push_str(" AND event_type = ?");
        }
        if query.user_id.is_some() {
            sql.push_str(" AND user_id = ?");
        }
        if query.resource_type.is_some() {
            sql.push_str(" AND resource_type = ?");
        }
        if query.action.is_some() {
            sql.push_str(" AND action LIKE ?");
        }
        if query.severity.is_some() {
            sql.push_str(" AND severity = ?");
        }
        if query.start_date.is_some() {
            sql.push_str(" AND created_at >= ?");
        }
        if query.end_date.is_some() {
            sql.push_str(" AND created_at <= ?");
        }
        
        sql.push_str(" ORDER BY created_at DESC");
        let limit = query.limit.unwrap_or(100);
        let offset = query.offset.unwrap_or(0);
        sql.push_str(&format!(" LIMIT {} OFFSET {}", limit, offset));

        // Build query with bindings
        let mut query_builder = sqlx::query(&sql);
        
        if let Some(ref service_name) = query.service_name {
            query_builder = query_builder.bind(service_name);
        }
        if let Some(ref event_type) = query.event_type {
            query_builder = query_builder.bind(event_type);
        }
        if let Some(ref user_id) = query.user_id {
            query_builder = query_builder.bind(user_id);
        }
        if let Some(ref resource_type) = query.resource_type {
            query_builder = query_builder.bind(resource_type);
        }
        if let Some(ref action) = query.action {
            query_builder = query_builder.bind(format!("%{}%", action));
        }
        if let Some(ref severity) = query.severity {
            query_builder = query_builder.bind(severity);
        }
        if let Some(start_date) = query.start_date {
            query_builder = query_builder.bind(start_date);
        }
        if let Some(end_date) = query.end_date {
            query_builder = query_builder.bind(end_date);
        }

        let rows = query_builder.fetch_all(&self.pool).await?;

        // Parse JSON metadata field and build AuditLog structs
        let mut parsed_logs = Vec::new();
        for row in rows {
            let metadata_str: Option<String> = row.try_get(9).ok().flatten();
            let metadata = metadata_str
                .and_then(|s| serde_json::from_str(&s).ok());
            
            parsed_logs.push(AuditLog {
                id: row.try_get(0)?,
                service_name: row.try_get(1)?,
                event_type: row.try_get(2)?,
                user_id: row.try_get(3).ok().flatten(),
                resource_type: row.try_get(4).ok().flatten(),
                resource_id: row.try_get(5).ok().flatten(),
                action: row.try_get(6)?,
                ip_address: row.try_get(7).ok().flatten(),
                user_agent: row.try_get(8).ok().flatten(),
                metadata,
                severity: row.try_get(10)?,
                created_at: row.try_get(11)?,
            });
        }

        Ok(parsed_logs)
    }

    pub async fn get_log_by_id(&self, id: Uuid) -> Result<Option<AuditLog>> {
        let row = sqlx::query(
            "SELECT id, service_name, event_type, user_id, resource_type, 
             resource_id, action, ip_address, user_agent, metadata, severity, created_at
             FROM audit_logs WHERE id = ?"
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(row) = row {
            let metadata_str: Option<String> = row.try_get(9).ok().flatten();
            let metadata = metadata_str
                .and_then(|s| serde_json::from_str(&s).ok());
            
            Ok(Some(AuditLog {
                id: row.try_get(0)?,
                service_name: row.try_get(1)?,
                event_type: row.try_get(2)?,
                user_id: row.try_get(3).ok().flatten(),
                resource_type: row.try_get(4).ok().flatten(),
                resource_id: row.try_get(5).ok().flatten(),
                action: row.try_get(6)?,
                ip_address: row.try_get(7).ok().flatten(),
                user_agent: row.try_get(8).ok().flatten(),
                metadata,
                severity: row.try_get(10)?,
                created_at: row.try_get(11)?,
            }))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[tokio::test]
    async fn test_create_log() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        
        // Create table
        sqlx::query(
            "CREATE TABLE audit_logs (
                id TEXT PRIMARY KEY,
                service_name TEXT NOT NULL,
                event_type TEXT NOT NULL,
                user_id TEXT,
                resource_type TEXT,
                resource_id TEXT,
                action TEXT NOT NULL,
                ip_address TEXT,
                user_agent TEXT,
                metadata TEXT,
                severity TEXT NOT NULL,
                created_at TEXT NOT NULL
            )"
        )
        .execute(&pool)
        .await
        .unwrap();

        let service = AuditService::new(pool);
        
        let log = CreateAuditLog {
            service_name: "test-service".to_string(),
            event_type: "test_event".to_string(),
            user_id: Some("user-123".to_string()),
            resource_type: None,
            resource_id: None,
            action: "test_action".to_string(),
            ip_address: None,
            user_agent: None,
            metadata: None,
            severity: "info".to_string(),
        };

        let result = service.create_log(log).await;
        assert!(result.is_ok());
        
        let created_log = result.unwrap();
        assert_eq!(created_log.service_name, "test-service");
        assert_eq!(created_log.event_type, "test_event");
        assert_eq!(created_log.action, "test_action");
    }

    #[tokio::test]
    async fn test_get_log_by_id() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        
        sqlx::query(
            "CREATE TABLE audit_logs (
                id TEXT PRIMARY KEY,
                service_name TEXT NOT NULL,
                event_type TEXT NOT NULL,
                user_id TEXT,
                resource_type TEXT,
                resource_id TEXT,
                action TEXT NOT NULL,
                ip_address TEXT,
                user_agent TEXT,
                metadata TEXT,
                severity TEXT NOT NULL,
                created_at TEXT NOT NULL
            )"
        )
        .execute(&pool)
        .await
        .unwrap();

        let service = AuditService::new(pool.clone());
        
        // Create a log
        let log = CreateAuditLog {
            service_name: "test-service".to_string(),
            event_type: "test_event".to_string(),
            user_id: None,
            resource_type: None,
            resource_id: None,
            action: "test_action".to_string(),
            ip_address: None,
            user_agent: None,
            metadata: None,
            severity: "info".to_string(),
        };

        let created_log = service.create_log(log).await.unwrap();
        let log_id = created_log.id;

        // Retrieve it
        let retrieved = service.get_log_by_id(log_id).await.unwrap();
        assert!(retrieved.is_some());
        let log = retrieved.unwrap();
        assert_eq!(log.id, log_id);
        assert_eq!(log.service_name, "test-service");

        // Test non-existent ID
        let non_existent = service.get_log_by_id(Uuid::new_v4()).await.unwrap();
        assert!(non_existent.is_none());
    }

    #[tokio::test]
    async fn test_search_logs() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        
        sqlx::query(
            "CREATE TABLE audit_logs (
                id TEXT PRIMARY KEY,
                service_name TEXT NOT NULL,
                event_type TEXT NOT NULL,
                user_id TEXT,
                resource_type TEXT,
                resource_id TEXT,
                action TEXT NOT NULL,
                ip_address TEXT,
                user_agent TEXT,
                metadata TEXT,
                severity TEXT NOT NULL,
                created_at TEXT NOT NULL
            )"
        )
        .execute(&pool)
        .await
        .unwrap();

        let service = AuditService::new(pool.clone());
        
        // Create multiple logs
        for i in 0..5 {
            let log = CreateAuditLog {
                service_name: format!("service-{}", i % 2),
                event_type: "test_event".to_string(),
                user_id: None,
                resource_type: None,
                resource_id: None,
                action: "test_action".to_string(),
                ip_address: None,
                user_agent: None,
                metadata: None,
                severity: "info".to_string(),
            };
            service.create_log(log).await.unwrap();
        }

        // Search for specific service
        let query = AuditLogQuery {
            service_name: Some("service-0".to_string()),
            event_type: None,
            user_id: None,
            resource_type: None,
            resource_id: None,
            action: None,
            severity: None,
            start_date: None,
            end_date: None,
            limit: Some(10),
            offset: Some(0),
        };

        let results = service.search_logs(query).await.unwrap();
        assert!(results.len() >= 2); // Should find at least 2 logs for service-0
        assert!(results.iter().all(|log| log.service_name == "service-0"));
    }
}
