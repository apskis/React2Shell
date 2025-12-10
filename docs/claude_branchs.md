#Fetching and Merging with Main in Powershell
# 1. Switch to main and pull latest
git checkout main
git pull origin main

# 2. Merge the feature branch
git merge origin/claude/rerun-scan-cached-results-018Mn8zmysnMqc1yrYg6J7Kz


#Deleting all Claude branches

# 1. Pull main first
git checkout main
git pull origin main

# 2. Delete all local claude branches
git branch | Where-Object { $_ -match 'claude/' } | ForEach-Object { git branch -D $_.Trim() }

# 3. Delete all remote claude branches
git branch -r | Where-Object { $_ -match 'origin/claude/' } | ForEach-Object { 
    $branch = $_.Trim() -replace 'origin/', ''
    git push origin --delete $branch
}

# 4. Clean up stale refs
git fetch --prune

