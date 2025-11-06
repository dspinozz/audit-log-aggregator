use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AuditLog {
    pub id: Uuid,
    pub service_name: String,
    pub event_type: String,
    pub user_id: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub action: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub severity: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, validator::Validate)]
pub struct CreateAuditLog {
    #[validate(length(min = 1, max = 100))]
    pub service_name: String,
    #[validate(length(min = 1, max = 50))]
    pub event_type: String,
    #[validate(length(max = 100))]
    pub user_id: Option<String>,
    #[validate(length(max = 50))]
    pub resource_type: Option<String>,
    #[validate(length(max = 100))]
    pub resource_id: Option<String>,
    #[validate(length(min = 1, max = 50))]
    pub action: String,
    #[validate(length(max = 45))] // IPv6 max length
    pub ip_address: Option<String>,
    #[validate(length(max = 500))]
    pub user_agent: Option<String>,
    pub metadata: Option<serde_json::Value>,
    #[validate(length(min = 1, max = 20))]
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogQuery {
    pub service_name: Option<String>,
    pub event_type: Option<String>,
    pub user_id: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub action: Option<String>,
    pub severity: Option<String>,
    pub start_date: Option<DateTime<Utc>>,
    pub end_date: Option<DateTime<Utc>>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceReport {
    pub report_type: String, // "GDPR" or "SOC2"
    pub start_date: DateTime<Utc>,
    pub end_date: DateTime<Utc>,
    pub total_events: i64,
    pub events_by_type: serde_json::Value,
    pub events_by_service: serde_json::Value,
    pub data_access_events: i64,
    pub data_modification_events: i64,
    pub authentication_events: i64,
    pub generated_at: DateTime<Utc>,
}

