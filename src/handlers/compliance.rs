use actix_web::{web, HttpResponse, HttpRequest};
use chrono::{DateTime, Utc};
use crate::services::compliance::ComplianceService;
use crate::services::rbac::RbacService;
use crate::services::auth::AuthService;
use crate::middleware::rbac::require_permission;
use crate::models::permission::PERM_VIEW_COMPLIANCE;

#[derive(serde::Deserialize)]
pub struct ReportQuery {
    pub report_type: String, // "GDPR" or "SOC2"
    pub start_date: Option<String>,
    pub end_date: Option<String>,
}

pub async fn generate_report(
    req: HttpRequest,
    query: web::Query<ReportQuery>,
    compliance_service: web::Data<ComplianceService>,
    rbac_service: web::Data<RbacService>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    // Check permission
    require_permission(&req, &rbac_service, &auth_service, PERM_VIEW_COMPLIANCE).await?;

    let start_date = query.start_date
        .as_ref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok().map(|dt| dt.with_timezone(&Utc)))
        .unwrap_or_else(|| Utc::now() - chrono::Duration::days(30));
    let end_date = query.end_date
        .as_ref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok().map(|dt| dt.with_timezone(&Utc)))
        .unwrap_or_else(|| Utc::now());

    let report = match query.report_type.as_str() {
        "GDPR" => compliance_service.generate_gdpr_report(start_date, end_date).await,
        "SOC2" => compliance_service.generate_soc2_report(start_date, end_date).await,
        _ => {
            return Ok(HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Invalid report type. Use 'GDPR' or 'SOC2'"
            })));
        }
    };

    match report {
        Ok(r) => Ok(HttpResponse::Ok().json(r)),
        Err(e) => Ok(HttpResponse::InternalServerError().json(serde_json::json!({
            "error": e.to_string()
        }))),
    }
}

