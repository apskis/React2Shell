You have local modifications. Stash them first, pull, then restore:

# Stash your local changes
git stash

# Pull main
git pull origin main

# Restore your local changes
git stash pop
