## Normal workflow (no conflicts):
You have local modifications. Stash them first, pull, then restore:

# Stash your local changes
git stash

# Pull main
git pull origin main

# Restore your local changes
git stash pop

---

## If you have merge conflicts (files deleted locally and remotely):

# Check current status
git status

# Remove conflicted files from index (if they're deleted on both sides)
git rm quick_check_proxy.py setup_webshare_proxies.py

# Complete the merge
git commit -m "Resolve merge: accept deletion of removed files"

# Now pull the latest changes
git pull origin main

---

## If you get "divergent branches" error:

# Option 1: Use merge strategy (recommended - preserves history)
git pull origin main --no-rebase

# OR configure merge as default and pull
git config pull.rebase false
git pull origin main

# Option 2: Use rebase strategy (cleaner history, but rewrites commits)
git pull origin main --rebase

# Option 3: Fast-forward only (fails if branches have diverged)
git pull origin main --ff-only
