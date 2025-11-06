#!/bin/bash
# API Test Runner - Run this script to test all endpoints
# Prerequisites: Server must be running (docker-compose up -d or cargo run --release)

set -e

BASE_URL="${BASE_URL:-http://localhost:8080}"
TOKEN_FILE="/tmp/audit_log_token.txt"
API_KEY_FILE="/tmp/audit_log_api_key.txt"

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

PASSED=0
FAILED=0

test_endpoint() {
    local name="$1"
    local method="$2"
    local url="$3"
    local headers="$4"
    local data="$5"
    local expected_code="$6"
    
    echo -n "Testing $name... "
    
    if [ -n "$data" ]; then
        RESPONSE=$(curl -s -w "\n%{http_code}" -X "$method" "$url" $headers -d "$data")
    else
        RESPONSE=$(curl -s -w "\n%{http_code}" -X "$method" "$url" $headers)
    fi
    
    HTTP_CODE=$(echo "$RESPONSE" | tail -n1)
    BODY=$(echo "$RESPONSE" | sed '$d')
    
    if [ "$HTTP_CODE" = "$expected_code" ]; then
        echo -e "${GREEN}✅ PASS${NC} (HTTP $HTTP_CODE)"
        ((PASSED++))
        
        # Extract tokens/IDs if needed
        case "$name" in
            "Login")
                TOKEN=$(echo "$BODY" | grep -o '"token":"[^"]*"' | cut -d'"' -f4)
                if [ -n "$TOKEN" ]; then
                    echo "$TOKEN" > "$TOKEN_FILE"
                fi
                ;;
            "Create API Key")
                API_KEY=$(echo "$BODY" | grep -o '"key":"[^"]*"' | cut -d'"' -f4)
                if [ -n "$API_KEY" ]; then
                    echo "$API_KEY" > "$API_KEY_FILE"
                fi
                ;;
        esac
        return 0
    else
        echo -e "${RED}❌ FAIL${NC} (HTTP $HTTP_CODE, expected $expected_code)"
        echo "$BODY" | head -3
        ((FAILED++))
        return 1
    fi
}

echo "=========================================="
echo "  Audit Log Aggregator - API Tests"
echo "=========================================="
echo ""

# Check server
echo "Checking if server is running..."
if ! curl -s -f "${BASE_URL}/api/health" > /dev/null 2>&1; then
    echo -e "${RED}❌ Server is not running!${NC}"
    echo "Start server with: docker-compose up -d"
    echo "Or: cargo run --release"
    exit 1
fi
echo -e "${GREEN}✅ Server is running${NC}"
echo ""

# Test 1: Health Check
test_endpoint "Health Check" "GET" "${BASE_URL}/api/health" "" "" "200"

# Test 2: Register User
USERNAME="testuser$(date +%s)"
test_endpoint "User Registration" "POST" "${BASE_URL}/api/auth/register" \
    '-H "Content-Type: application/json"' \
    "{\"username\":\"${USERNAME}\",\"email\":\"${USERNAME}@example.com\",\"password\":\"SecurePass123!\"}" \
    "201"

# Test 3: Login
test_endpoint "User Login" "POST" "${BASE_URL}/api/auth/login" \
    '-H "Content-Type: application/json"' \
    "{\"username\":\"${USERNAME}\",\"password\":\"SecurePass123!\"}" \
    "200"

# Test 4: Create API Key
TOKEN=$(cat "$TOKEN_FILE" 2>/dev/null || echo "")
if [ -z "$TOKEN" ]; then
    echo -e "${YELLOW}⚠️  Skipping API Key test - no token${NC}"
    ((FAILED++))
else
    test_endpoint "Create API Key" "POST" "${BASE_URL}/api/api-keys" \
        '-H "Content-Type: application/json" -H "Authorization: Bearer '"$TOKEN"'"' \
        '{"service_name":"test-service"}' \
        "201"
fi

# Test 5: Create Log
API_KEY=$(cat "$API_KEY_FILE" 2>/dev/null || echo "")
if [ -z "$API_KEY" ]; then
    echo -e "${YELLOW}⚠️  Skipping Log Creation - no API key${NC}"
    ((FAILED++))
else
    test_endpoint "Create Audit Log" "POST" "${BASE_URL}/api/logs" \
        '-H "Content-Type: application/json" -H "X-API-Key: '"$API_KEY"'"' \
        '{"service_name":"test-service","event_type":"user_action","action":"create","severity":"info","user_id":"user-123","resource_type":"document","resource_id":"doc-456"}' \
        "201"
fi

# Test 6: Search Logs
if [ -z "$TOKEN" ]; then
    echo -e "${YELLOW}⚠️  Skipping Search - no token${NC}"
    ((FAILED++))
else
    test_endpoint "Search Logs" "GET" "${BASE_URL}/api/logs/search?service_name=test-service&limit=5" \
        '-H "Authorization: Bearer '"$TOKEN"'"' \
        "" \
        "200"
fi

# Test 7: List Users
if [ -z "$TOKEN" ]; then
    echo -e "${YELLOW}⚠️  Skipping List Users - no token${NC}"
    ((FAILED++))
else
    test_endpoint "List Users" "GET" "${BASE_URL}/api/users" \
        '-H "Authorization: Bearer '"$TOKEN"'"' \
        "" \
        "200"
fi

# Test 8: GDPR Report
if [ -z "$TOKEN" ]; then
    echo -e "${YELLOW}⚠️  Skipping GDPR Report - no token${NC}"
    ((FAILED++))
else
    test_endpoint "Generate GDPR Report" "GET" "${BASE_URL}/api/compliance/report?report_type=GDPR&start_date=2024-01-01T00:00:00Z&end_date=2024-12-31T23:59:59Z" \
        '-H "Authorization: Bearer '"$TOKEN"'"' \
        "" \
        "200"
fi

# Test 9: Export CSV
if [ -z "$TOKEN" ]; then
    echo -e "${YELLOW}⚠️  Skipping CSV Export - no token${NC}"
    ((FAILED++))
else
    echo -n "Testing Export to CSV... "
    HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/test_export.csv \
        "${BASE_URL}/api/export/csv?service_name=test-service" \
        -H "Authorization: Bearer $TOKEN")
    if [ "$HTTP_CODE" = "200" ] && [ -f /tmp/test_export.csv ] && [ -s /tmp/test_export.csv ]; then
        echo -e "${GREEN}✅ PASS${NC} (HTTP $HTTP_CODE)"
        ((PASSED++))
    else
        echo -e "${RED}❌ FAIL${NC} (HTTP $HTTP_CODE)"
        ((FAILED++))
    fi
fi

echo ""
echo "=========================================="
echo "  Test Results"
echo "=========================================="
echo -e "${GREEN}✅ Passed: $PASSED${NC}"
echo -e "${RED}❌ Failed: $FAILED${NC}"
echo ""

if [ $FAILED -eq 0 ]; then
    echo -e "${GREEN}🎉 All tests passed!${NC}"
    exit 0
else
    echo -e "${RED}Some tests failed${NC}"
    exit 1
fi
