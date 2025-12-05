# Git Commands for Version v2.2 Release

## Step 1: Check Status and Review Changes
```bash
# Check what files have changed
git status

# Review the changes
git diff

# See a summary of changes
git diff --stat
```

## Step 2: Stage All Changes
```bash
# Stage all modified files
git add .

# Or stage specific files
git add react_scanner_proxy.py Playbook.md quick_check_proxy.py

# Verify what's staged
git status
```

## Step 3: Commit Changes
```bash
# Commit with descriptive message
git commit -m "Release v2.2: Add --proxy option and enhance Playbook with tech-detect workflows

- Added --proxy option for simpler single proxy setup
- Enhanced Playbook.md with httpx tech-detect integration
- Added multiple one-liner workflow options (basic, tech-detect, filtered)
- Merged quick_start_guide.md content into Playbook.md
- Updated all examples to use new --proxy option
- Added comprehensive tool suite documentation
- Version bump: v2.1 -> v2.2"
```

## Step 4: Create Version Tag
```bash
# Create annotated tag (recommended - includes metadata)
git tag -a v2.2 -m "Release v2.2: Enhanced proxy options and Playbook documentation

Features:
- New --proxy option for simpler proxy setup
- Tech-detect integration in workflows
- Comprehensive Playbook with all tools
- Improved documentation and examples"
```

## Step 5: Push to Remote
```bash
# Push commits to remote
git push origin main

# Or if your branch is named differently
git push origin master

# Push tags to remote
git push origin v2.2

# Or push all tags at once
git push origin --tags
```

## Alternative: All-in-One Commands
```bash
# Complete workflow in sequence
git add .
git commit -m "Release v2.2: Add --proxy option and enhance Playbook with tech-detect workflows

- Added --proxy option for simpler single proxy setup
- Enhanced Playbook.md with httpx tech-detect integration
- Added multiple one-liner workflow options (basic, tech-detect, filtered)
- Merged quick_start_guide.md content into Playbook.md
- Updated all examples to use new --proxy option
- Added comprehensive tool suite documentation
- Version bump: v2.1 -> v2.2"

git tag -a v2.2 -m "Release v2.2: Enhanced proxy options and Playbook documentation"

git push origin main
git push origin v2.2
```

## Verify After Push
```bash
# Check remote tags
git ls-remote --tags origin

# View tag details
git show v2.2

# Check commit history
git log --oneline --decorate -5
```

## Rollback (If Needed)
```bash
# Undo last commit (keeps changes)
git reset --soft HEAD~1

# Delete tag locally
git tag -d v2.2

# Delete tag on remote
git push origin --delete v2.2
```

