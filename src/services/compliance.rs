use sqlx::SqlitePool;
use sqlx::Row;
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::json;
use crate::models::audit_log::ComplianceReport;

#[derive(Clone)]
pub struct ComplianceService {
    pool: SqlitePool,
}

impl ComplianceService {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn generate_gdpr_report(
        &self,
        start_date: DateTime<Utc>,
        end_date: DateTime<Utc>,
    ) -> Result<ComplianceReport> {
        // GDPR focuses on data access, modification, and deletion
        let total_events = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM audit_logs WHERE created_at >= ? AND created_at <= ?"
        )
        .bind(start_date)
        .bind(end_date)
        .fetch_one(&self.pool)
        .await?;

        let data_access = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM audit_logs 
             WHERE created_at >= ? AND created_at <= ? 
             AND (action LIKE '%read%' OR action LIKE '%view%' OR action LIKE '%access%')"
        )
        .bind(start_date)
        .bind(end_date)
        .fetch_one(&self.pool)
        .await?;

        let data_modification = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM audit_logs 
             WHERE created_at >= ? AND created_at <= ? 
             AND (action LIKE '%create%' OR action LIKE '%update%' OR action LIKE '%delete%')"
        )
        .bind(start_date)
        .bind(end_date)
        .fetch_one(&self.pool)
        .await?;

        let authentication = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM audit_logs 
             WHERE created_at >= ? AND created_at <= ? 
             AND event_type IN ('login', 'logout', 'authentication')"
        )
        .bind(start_date)
        .bind(end_date)
        .fetch_one(&self.pool)
        .await?;

        let events_by_type = self.get_events_by_type(start_date, end_date).await?;
        let events_by_service = self.get_events_by_service(start_date, end_date).await?;

        Ok(ComplianceReport {
            report_type: "GDPR".to_string(),
            start_date,
            end_date,
            total_events,
            events_by_type,
            events_by_service,
            data_access_events: data_access,
            data_modification_events: data_modification,
            authentication_events: authentication,
            generated_at: Utc::now(),
        })
    }

    pub async fn generate_soc2_report(
        &self,
        start_date: DateTime<Utc>,
        end_date: DateTime<Utc>,
    ) -> Result<ComplianceReport> {
        // SOC2 focuses on security, availability, processing integrity
        let total_events = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM audit_logs WHERE created_at >= ? AND created_at <= ?"
        )
        .bind(start_date)
        .bind(end_date)
        .fetch_one(&self.pool)
        .await?;

        let data_access = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM audit_logs 
             WHERE created_at >= ? AND created_at <= ? 
             AND severity IN ('high', 'critical')"
        )
        .bind(start_date)
        .bind(end_date)
        .fetch_one(&self.pool)
        .await?;

        let data_modification = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM audit_logs 
             WHERE created_at >= ? AND created_at <= ? 
             AND action LIKE '%delete%'"
        )
        .bind(start_date)
        .bind(end_date)
        .fetch_one(&self.pool)
        .await?;

        let authentication = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM audit_logs 
             WHERE created_at >= ? AND created_at <= ? 
             AND event_type IN ('login', 'logout', 'authentication', 'authorization')"
        )
        .bind(start_date)
        .bind(end_date)
        .fetch_one(&self.pool)
        .await?;

        let events_by_type = self.get_events_by_type(start_date, end_date).await?;
        let events_by_service = self.get_events_by_service(start_date, end_date).await?;

        Ok(ComplianceReport {
            report_type: "SOC2".to_string(),
            start_date,
            end_date,
            total_events,
            events_by_type,
            events_by_service,
            data_access_events: data_access,
            data_modification_events: data_modification,
            authentication_events: authentication,
            generated_at: Utc::now(),
        })
    }

    async fn get_events_by_type(
        &self,
        start_date: DateTime<Utc>,
        end_date: DateTime<Utc>,
    ) -> Result<serde_json::Value> {
        let rows = sqlx::query(
            "SELECT event_type, COUNT(*) as count 
             FROM audit_logs 
             WHERE created_at >= ? AND created_at <= ? 
             GROUP BY event_type"
        )
        .bind(start_date)
        .bind(end_date)
        .fetch_all(&self.pool)
        .await?;

        let mut result = json!({});
        for row in rows {
            let event_type: String = row.try_get(0)?;
            let count: i64 = row.try_get(1)?;
            result[event_type] = json!(count);
        }

        Ok(result)
    }

    async fn get_events_by_service(
        &self,
        start_date: DateTime<Utc>,
        end_date: DateTime<Utc>,
    ) -> Result<serde_json::Value> {
        let rows = sqlx::query(
            "SELECT service_name, COUNT(*) as count 
             FROM audit_logs 
             WHERE created_at >= ? AND created_at <= ? 
             GROUP BY service_name"
        )
        .bind(start_date)
        .bind(end_date)
        .fetch_all(&self.pool)
        .await?;

        let mut result = json!({});
        for row in rows {
            let service_name: String = row.try_get(0)?;
            let count: i64 = row.try_get(1)?;
            result[service_name] = json!(count);
        }

        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_gdpr_report_generation() {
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

        // Insert test logs
        let now = Utc::now();
        for i in 0..5 {
            sqlx::query(
                "INSERT INTO audit_logs (id, service_name, event_type, action, severity, created_at) 
                 VALUES (?, ?, ?, ?, ?, ?)"
            )
            .bind(uuid::Uuid::new_v4())
            .bind("test-service")
            .bind(if i % 2 == 0 { "authentication" } else { "data_access" })
            .bind(if i % 2 == 0 { "login" } else { "read" })
            .bind("info")
            .bind(now)
            .execute(&pool)
            .await
            .unwrap();
        }

        let service = ComplianceService::new(pool);
        let start_date = now - chrono::Duration::days(1);
        let end_date = now + chrono::Duration::days(1);

        let report = service.generate_gdpr_report(start_date, end_date).await.unwrap();
        
        assert_eq!(report.report_type, "GDPR");
        assert_eq!(report.total_events, 5);
        assert!(report.authentication_events > 0);
    }

    #[tokio::test]
    async fn test_soc2_report_generation() {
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

        let now = Utc::now();
        sqlx::query(
            "INSERT INTO audit_logs (id, service_name, event_type, action, severity, created_at) 
             VALUES (?, ?, ?, ?, ?, ?)"
        )
        .bind(uuid::Uuid::new_v4())
        .bind("test-service")
        .bind("authentication")
        .bind("login")
        .bind("high")
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();

        let service = ComplianceService::new(pool);
        let start_date = now - chrono::Duration::days(1);
        let end_date = now + chrono::Duration::days(1);

        let report = service.generate_soc2_report(start_date, end_date).await.unwrap();
        
        assert_eq!(report.report_type, "SOC2");
        assert_eq!(report.total_events, 1);
    }
}
