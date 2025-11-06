use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq, Eq, Hash)]
pub struct Permission {
    pub id: Uuid,
    pub name: String,
    pub resource: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePermission {
    pub name: String,
    pub resource: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct RolePermission {
    pub role_id: Uuid,
    pub permission_id: Uuid,
}

// Predefined permissions
pub const PERM_VIEW_LOGS: &str = "logs:view";
pub const PERM_SEARCH_LOGS: &str = "logs:search";
pub const PERM_EXPORT_LOGS: &str = "logs:export";
pub const PERM_VIEW_COMPLIANCE: &str = "compliance:view";
pub const PERM_MANAGE_USERS: &str = "users:manage";
pub const PERM_MANAGE_ROLES: &str = "roles:manage";

