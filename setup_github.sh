#!/bin/bash
# Script to create GitHub repo and push code

REPO_NAME="audit-log-aggregator"
DESCRIPTION="High-performance audit log aggregation and analysis system built with Rust"

echo "Creating GitHub repository: $REPO_NAME"
echo "Description: $DESCRIPTION"
echo ""

# Check if gh CLI is available
if ! command -v gh &> /dev/null; then
    echo "❌ GitHub CLI (gh) not found"
    echo "Install from: https://cli.github.com/"
    exit 1
fi

# Check authentication
if ! gh auth status &> /dev/null; then
    echo "❌ Not authenticated with GitHub"
    echo "Run: gh auth login"
    exit 1
fi

# Create repository
echo "Creating repository..."
gh repo create "$REPO_NAME" \
    --description "$DESCRIPTION" \
    --public \
    --source=. \
    --remote=origin \
    --push

echo ""
echo "✅ Repository created and code pushed!"
echo "View at: https://github.com/$(gh api user --jq .login)/$REPO_NAME"
