# Audit Log Aggregator & Analyzer

A high-performance, secure audit log aggregation and analysis system built with Rust. Designed for organizations that need to collect, search, and analyze logs from multiple services with compliance reporting capabilities.

## Features

- **Multi-Service Log Collection**: Collect audit logs from multiple services via REST API with API key authentication
- **Real-Time Search & Filtering**: Fast search with multiple filter criteria (service, user, date, severity, etc.)
- **Compliance Reporting**: Generate GDPR and SOC2 compliance reports
- **RBAC (Role-Based Access Control)**: Secure access control with roles and permissions
- **Export Capabilities**: Export logs to CSV and PDF formats
- **High Performance**: Built with Rust for maximum throughput and memory safety
- **SQLite Database**: Lightweight, embedded database for easy deployment
- **Docker Support**: Containerized deployment with Docker and docker-compose
- **CI/CD**: Automated testing and security scanning with GitHub Actions

## Technology Stack

- **Rust** - Systems programming language for performance and safety
- **Actix-web** - High-performance web framework
- **SQLx** - Async SQL toolkit with compile-time checked queries
- **SQLite** - Embedded database
- **JWT** - Token-based authentication
- **bcrypt** - Password hashing
- **Docker** - Containerization
- **GitHub Actions** - CI/CD pipeline

## Quick Start

### Using Docker (Recommended)

```bash
# Clone the repository
git clone <your-repo-url>
cd audit-log-aggregator

# Set environment variables
cp .env.example .env
# Edit .env and set JWT_SECRET

# Start with docker-compose
docker-compose up -d

# The API will be available at http://localhost:8080
```

### Manual Setup

1. **Prerequisites**:
   - Rust 1.70+ ([install from rustup.rs](https://rustup.rs/))
   - SQLite (usually pre-installed)

2. **Install and Build**:
```bash
cargo build --release
```

3. **Set Environment Variables**:
```bash
export DATABASE_URL="sqlite:./audit_logs.db"
export JWT_SECRET="your-secret-key-change-in-production-min-32-chars"
export SERVER_HOST="0.0.0.0"
export SERVER_PORT="8080"
export LOG_LEVEL="info"
```

4. **Run**:
```bash
cargo run --release
```

The server will start on `http://localhost:8080`

## API Endpoints

### Authentication

#### Register User
```http
POST /api/auth/register
Content-Type: application/json

{
  "username": "admin",
  "email": "admin@example.com",
  "password": "securepassword123"
}
```

#### Login
```http
POST /api/auth/login
Content-Type: application/json

{
  "username": "admin",
  "password": "securepassword123"
}
```

Response:
```json
{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "user": {
    "id": "uuid",
    "username": "admin",
    "email": "admin@example.com",
    "roles": ["admin"]
  }
}
```

### API Key Management (Requires Admin)

#### Create API Key
```http
POST /api/api-keys
Authorization: Bearer <admin-token>
Content-Type: application/json

{
  "service_name": "user-service"
}
```

Response includes the API key (shown only once):
```json
{
  "id": "uuid",
  "key": "ak_xxxxxxxxxxxxx",
  "service_name": "user-service",
  "created_at": "2024-01-01T00:00:00Z"
}
```

### Log Ingestion (Requires API Key)

#### Create Audit Log
```http
POST /api/logs
X-API-Key: ak_xxxxxxxxxxxxx
Content-Type: application/json

{
  "event_type": "authentication",
  "user_id": "user-123",
  "resource_type": "user",
  "resource_id": "user-123",
  "action": "login",
  "severity": "info",
  "metadata": {
    "ip": "192.168.1.1"
  }
}
```

**Note**: The `service_name` is automatically set from the API key for security.

### Log Search (Requires Authentication)

#### Search Logs
```http
GET /api/logs/search?service_name=user-service&severity=high&limit=50
Authorization: Bearer <token>
```

Query Parameters:
- `service_name` - Filter by service name
- `event_type` - Filter by event type
- `user_id` - Filter by user ID
- `resource_type` - Filter by resource type
- `action` - Filter by action (supports LIKE)
- `severity` - Filter by severity (info, warning, error, critical)
- `start_date` - ISO 8601 date
- `end_date` - ISO 8601 date
- `limit` - Results limit (default: 100)
- `offset` - Pagination offset (default: 0)

### Compliance Reports (Requires Authentication)

#### Generate GDPR Report
```http
GET /api/compliance/report?report_type=GDPR&start_date=2024-01-01T00:00:00Z&end_date=2024-12-31T23:59:59Z
Authorization: Bearer <token>
```

#### Generate SOC2 Report
```http
GET /api/compliance/report?report_type=SOC2&start_date=2024-01-01T00:00:00Z&end_date=2024-12-31T23:59:59Z
Authorization: Bearer <token>
```

### Export (Requires Authentication)

#### Export to CSV
```http
GET /api/export/csv?service_name=user-service&start_date=2024-01-01T00:00:00Z
Authorization: Bearer <token>
```

#### Export to PDF
```http
GET /api/export/pdf?service_name=user-service&start_date=2024-01-01T00:00:00Z
Authorization: Bearer <token>
```

### User Management (Requires Admin)

#### List Users
```http
GET /api/users
Authorization: Bearer <admin-token>
```

#### Assign Role to User
```http
POST /api/users/assign-role
Authorization: Bearer <admin-token>
Content-Type: application/json

{
  "user_id": "uuid",
  "role_id": "uuid"
}
```

### Health Check

#### Health Check
```http
GET /api/health
```

## Default Roles and Permissions

The system comes with three default roles:

1. **admin** - Full access to all features
2. **auditor** - Read-only access to logs and compliance reports
3. **viewer** - Limited read access to logs

### Permissions

- `logs:view` - View individual logs
- `logs:search` - Search logs
- `logs:export` - Export logs
- `compliance:view` - View compliance reports
- `users:manage` - Manage users
- `roles:manage` - Manage roles and permissions

## Testing

### Run Tests
```bash
# Run all tests
cargo test

# Run with output
cargo test -- --nocapture

# Run specific test
cargo test test_user_registration
```

### Test Coverage
- Unit tests for all services (14 tests)
- Integration tests for API endpoints (8 tests)
- Error case testing
- Security testing

**Coverage**: ~40-50% of codebase

## Docker

### Build Image
```bash
docker build -t audit-log-aggregator .
```

### Run Container
```bash
docker run -p 8080:8080 \
  -e JWT_SECRET="your-secret-key" \
  -e DATABASE_URL="sqlite:/app/data/audit_logs.db" \
  -v $(pwd)/data:/app/data \
  audit-log-aggregator
```

### Docker Compose
```bash
docker-compose up -d
```

## CI/CD

The project includes GitHub Actions workflows for:
- Automated testing
- Code formatting checks
- Linting (clippy)
- Security auditing (cargo-audit)
- Test coverage reporting

## Security Features

- **JWT Authentication**: Secure token-based authentication
- **API Key Authentication**: For service-to-service communication
- **Password Hashing**: bcrypt for secure password storage
- **RBAC**: Fine-grained access control
- **Input Validation**: Validated inputs to prevent injection attacks
- **SQL Injection Protection**: Parameterized queries via SQLx
- **Rate Limiting**: Protection against abuse

## Performance Considerations

- **High Throughput**: Rust's zero-cost abstractions enable high-performance log ingestion
- **Efficient Queries**: Indexed database queries for fast search
- **Async Operations**: Non-blocking I/O for concurrent request handling
- **Memory Safety**: Rust's ownership system prevents memory-related vulnerabilities

## Development

### Project Structure
```
audit-log-aggregator/
├── src/
│   ├── models/          # Data models
│   ├── handlers/        # HTTP request handlers
│   ├── middleware/      # Auth and RBAC middleware
│   ├── services/        # Business logic services
│   ├── config/          # Configuration
│   └── main.rs         # Application entry point
├── tests/              # Integration tests
├── migrations/          # Database migrations
├── Dockerfile          # Docker configuration
├── docker-compose.yml  # Docker Compose setup
└── Cargo.toml         # Rust dependencies
```

### Running Migrations
Migrations are automatically run on application startup. To manually run:
```bash
sqlx migrate run
```

## License

This project is created for portfolio purposes.

## Contributing

This is a portfolio project. For questions or suggestions, please open an issue.
