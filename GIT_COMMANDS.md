# Git Commit and Push Commands

## Initial Setup (First Time Only)

```bash
# Add .gitignore
git add .gitignore

# Stage all project files
git add *.py *.md *.txt

# Initial commit
git commit -m "Initial commit: React2Shell scanner suite v1.0.0

- Add React2Shell (CVE-2025-55182) scanner with proxy support
- Add Webshare.io proxy setup script
- Add safe PoC validator for bug bounty submissions
- Add results analyzer with report generation
- Add quick proxy checker for fast triage
- Fix datetime import issues
- Add requirements.txt with dependencies
- Add .gitignore for Python projects"

# Create initial version tag
git tag -a v1.0.0 -m "Version 1.0.0 - Initial release

Features:
- Multi-target scanner with proxy rotation
- WAF detection (Cloudflare, AWS, Google Cloud)
- Flight protocol verification
- React 19.x vulnerability detection
- Bug bounty report generation
- Safe PoC validation"

# Push to remote (if remote is configured)
git push origin main
git push origin v1.0.0
```

## Standard Workflow (For Future Changes)

### 1. Check Status
```bash
git status
```

### 2. Stage Changes
```bash
# Stage specific files
git add setup_webshare_proxies.py analyze_results.py

# Or stage all changes
git add .
```

### 3. Commit with Semantic Versioning

#### Patch Release (v1.0.1) - Bug fixes
```bash
git commit -m "fix: resolve datetime import and formatting issues

- Fix datetime import in setup_webshare_proxies.py
- Fix datetime formatting in analyze_results.py report template
- Add .gitignore for Python cache files

Version: v1.0.1"

git tag -a v1.0.1 -m "Version 1.0.1 - Bug fixes"
```

#### Minor Release (v1.1.0) - New features
```bash
git commit -m "feat: add new feature description

- Description of new feature
- Additional improvements

Version: v1.1.0"

git tag -a v1.1.0 -m "Version 1.1.0 - New features"
```

#### Major Release (v2.0.0) - Breaking changes
```bash
git commit -m "feat!: major update with breaking changes

BREAKING CHANGE: description of breaking changes
- New major feature
- Breaking change details

Version: v2.0.0"

git tag -a v2.0.0 -m "Version 2.0.0 - Major release"
```

### 4. Push to Remote
```bash
# Push commits
git push origin main

# Push tags
git push origin --tags

# Or push specific tag
git push origin v1.0.1
```

## Versioning Strategy

Follow [Semantic Versioning](https://semver.org/): `MAJOR.MINOR.PATCH`

- **MAJOR** (v2.0.0): Breaking changes
- **MINOR** (v1.1.0): New features, backward compatible
- **PATCH** (v1.0.1): Bug fixes, backward compatible

## Quick Reference Commands

```bash
# View all tags
git tag -l

# View tag details
git show v1.0.0

# Delete local tag (if needed)
git tag -d v1.0.1

# Delete remote tag (if needed)
git push origin --delete v1.0.1

# View commit history
git log --oneline --graph --decorate

# View changes since last commit
git diff

# View staged changes
git diff --cached
```

## Example: Complete Workflow for Current Changes

```bash
# 1. Check what changed
git status

# 2. Stage the fixes
git add setup_webshare_proxies.py analyze_results.py requirements.txt .gitignore

# 3. Commit with version
git commit -m "fix: resolve datetime import and formatting issues

- Fix datetime import in setup_webshare_proxies.py (moved to top-level)
- Fix datetime formatting in analyze_results.py (use .format() method)
- Add requirements.txt with dependencies
- Add .gitignore to exclude Python cache files

Version: v1.0.1"

# 4. Create tag
git tag -a v1.0.1 -m "Version 1.0.1 - Bug fixes and improvements

- Fixed datetime import issues
- Fixed report template formatting
- Added dependency management
- Added .gitignore"

# 5. Push everything
git push origin main
git push origin v1.0.1
```

