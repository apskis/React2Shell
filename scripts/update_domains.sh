#!/bin/bash
#
# Fetch latest bug bounty domains from bounty-targets-data
# Run via cron to keep domains.txt updated
#

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
DOMAINS_FILE="$PROJECT_DIR/domains.txt"
LOG_FILE="$PROJECT_DIR/logs/domain_update.log"

# GitHub raw URL
SOURCE_URL="https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/domains.txt"

# Ensure logs directory exists
mkdir -p "$PROJECT_DIR/logs"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"
}

log "Starting domain list update..."

# Fetch new list
if curl -fsSL "$SOURCE_URL" -o "$DOMAINS_FILE"; then
    NEW_COUNT=$(wc -l < "$DOMAINS_FILE")
    log "SUCCESS: Updated domains.txt ($NEW_COUNT domains)"
else
    log "ERROR: Failed to download from $SOURCE_URL"
    exit 1
fi

log "Domain update complete"
