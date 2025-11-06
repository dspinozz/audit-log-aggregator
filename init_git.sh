#!/bin/bash
# Initialize git repository and prepare for GitHub push

echo "Initializing git repository..."
git init
git branch -M main

echo ""
echo "Adding files..."
git add .

echo ""
echo "Creating initial commit..."
git commit -m "Initial commit: Audit log aggregator

- High-performance audit log aggregation and analysis system
- Built with Rust and Actix-web
- Features: Multi-service log collection, real-time search, compliance reporting
- RBAC, API key authentication, CSV/PDF export
- Comprehensive test suite (20/21 tests passing)
- Docker support with docker-compose
- CI/CD with GitHub Actions"

echo ""
echo "✅ Git repository initialized!"
echo ""
echo "Next steps:"
echo "  1. Create repository on GitHub.com or run: ./setup_github.sh"
echo "  2. Add remote: git remote add origin <repo-url>"
echo "  3. Push: git push -u origin main"
