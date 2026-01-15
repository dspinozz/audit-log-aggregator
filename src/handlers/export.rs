use actix_web::{web, HttpResponse, HttpRequest};
use crate::services::export::ExportService;
use crate::services::audit::AuditService;
use crate::services::rbac::RbacService;
use crate::services::auth::AuthService;
use crate::middleware::rbac::require_permission;
use crate::models::permission::PERM_EXPORT_LOGS;
use crate::models::audit_log::AuditLogQuery;

pub async fn export_csv(
    req: HttpRequest,
    query: web::Query<AuditLogQuery>,
    audit_service: web::Data<AuditService>,
    rbac_service: web::Data<RbacService>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    // Check permission
    require_permission(&req, &rbac_service, &auth_service, PERM_EXPORT_LOGS).await?;

    let logs = audit_service.search_logs(query.into_inner()).await
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    let csv = ExportService::export_to_csv(&logs)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    Ok(HttpResponse::Ok()
        .content_type("text/csv")
        .append_header(("Content-Disposition", "attachment; filename=audit_logs.csv"))
        .body(csv))
}

pub async fn export_pdf(
    req: HttpRequest,
    query: web::Query<AuditLogQuery>,
    audit_service: web::Data<AuditService>,
    rbac_service: web::Data<RbacService>,
    auth_service: web::Data<AuthService>,
) -> Result<HttpResponse, actix_web::Error> {
    // Check permission
    require_permission(&req, &rbac_service, &auth_service, PERM_EXPORT_LOGS).await?;

    let logs = audit_service.search_logs(query.into_inner()).await
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    let pdf = ExportService::export_to_pdf(&logs, "Audit Log Report")
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;

    Ok(HttpResponse::Ok()
        .content_type("application/pdf")
        .append_header(("Content-Disposition", "attachment; filename=audit_logs.pdf"))
        .body(pdf))
}

