#!/bin/bash
set -e

# Iltero CLI - Version Bump Script
# Usage: ./scripts/bump-version.sh [major|minor|patch]
#
# This script:
# 1. Reads current version from pyproject.toml
# 2. Increments version based on bump type
# 3. Updates pyproject.toml with new version
# 4. Provides next steps for release process

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check arguments
if [ $# -eq 0 ]; then
    echo -e "${RED}Error: Missing version bump type${NC}"
    echo ""
    echo "Usage: $0 [major|minor|patch]"
    echo ""
    echo "Examples:"
    echo "  $0 patch   # 0.1.0 -> 0.1.1 (bug fixes)"
    echo "  $0 minor   # 0.1.0 -> 0.2.0 (new features)"
    echo "  $0 major   # 0.1.0 -> 1.0.0 (breaking changes)"
    exit 1
fi

BUMP_TYPE=$1

# Validate bump type
if [[ ! "$BUMP_TYPE" =~ ^(major|minor|patch)$ ]]; then
    echo -e "${RED}Error: Invalid bump type '$BUMP_TYPE'${NC}"
    echo "Must be one of: major, minor, patch"
    exit 1
fi

# Check if pyproject.toml exists
if [ ! -f "pyproject.toml" ]; then
    echo -e "${RED}Error: pyproject.toml not found${NC}"
    echo "Run this script from the repository root"
    exit 1
fi

# Extract current version
CURRENT_VERSION=$(grep '^version = ' pyproject.toml | sed 's/version = "\(.*\)"/\1/')

if [ -z "$CURRENT_VERSION" ]; then
    echo -e "${RED}Error: Could not extract version from pyproject.toml${NC}"
    exit 1
fi

echo -e "${YELLOW}Current version: $CURRENT_VERSION${NC}"

# Parse version components
IFS='.' read -r -a VERSION_PARTS <<< "$CURRENT_VERSION"
MAJOR="${VERSION_PARTS[0]}"
MINOR="${VERSION_PARTS[1]}"
PATCH="${VERSION_PARTS[2]}"

# Bump version based on type
case $BUMP_TYPE in
    major)
        MAJOR=$((MAJOR + 1))
        MINOR=0
        PATCH=0
        ;;
    minor)
        MINOR=$((MINOR + 1))
        PATCH=0
        ;;
    patch)
        PATCH=$((PATCH + 1))
        ;;
esac

NEW_VERSION="$MAJOR.$MINOR.$PATCH"
echo -e "${GREEN}New version: $NEW_VERSION${NC}"

# Update pyproject.toml (handle both macOS and Linux)
if [[ "$OSTYPE" == "darwin"* ]]; then
    # macOS
    sed -i '' "s/^version = \".*\"/version = \"$NEW_VERSION\"/" pyproject.toml
else
    # Linux
    sed -i "s/^version = \".*\"/version = \"$NEW_VERSION\"/" pyproject.toml
fi

# Verify update
UPDATED_VERSION=$(grep '^version = ' pyproject.toml | sed 's/version = "\(.*\)"/\1/')
if [ "$UPDATED_VERSION" != "$NEW_VERSION" ]; then
    echo -e "${RED}Error: Failed to update version in pyproject.toml${NC}"
    exit 1
fi

echo ""
echo -e "${GREEN}✅ Version bumped successfully!${NC}"
echo ""
echo "pyproject.toml has been updated to version $NEW_VERSION"
echo ""
# ``iltero/version.py`` deliberately reads installed package metadata rather
# than carrying a second literal, so there is nothing to bump there. Re-install
# so the running CLI reports the new version — it is recorded in every
# record the CLI produces, and a stale value lands in evidence.
echo -e "${YELLOW}Run 'pdm install' so the CLI reports ${NEW_VERSION}.${NC}"
echo ""

echo -e "${YELLOW}Next steps:${NC}"
echo ""
echo "1. Move the [Unreleased] entries of CHANGELOG.md under:"
echo "   ## [$NEW_VERSION] - $(date +%Y-%m-%d)"
echo "   (the release refuses a tag whose section is missing or whose [Unreleased] is not empty)"
echo ""
echo "2. Open a pull request with pyproject.toml, pdm.lock and CHANGELOG.md and merge it to main."
echo ""
echo "3. Wait for CI on main to pass, then push the tag from that commit:"
echo "   git tag -a v$NEW_VERSION -m 'Release v$NEW_VERSION'"
echo "   git push origin v$NEW_VERSION"
echo ""
echo "4. Watch the release workflow: https://github.com/ilterohq/iltero-cli/actions"
echo ""
echo -e "${GREEN}Pushing the tag is the release; nothing is published by hand.${NC}"
