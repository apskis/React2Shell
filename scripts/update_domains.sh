#!/bin/bash
#
# Fetch latest bug bounty domains from bounty-targets-data
# Run via cron to keep domains.txt updated
#

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
DOMAINS_FILE="$PROJECT_DIR/domains.txt"
BACKUP_FILE="$PROJECT_DIR/domains.txt.bak"
LOG_FILE="$PROJECT_DIR/logs/domain_update.log"

# GitHub raw URL
SOURCE_URL="https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/domains.txt"

# Ensure logs directory exists
mkdir -p "$PROJECT_DIR/logs"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"
}

log "Starting domain list update..."

# Backup existing file
if [[ -f "$DOMAINS_FILE" ]]; then
    cp "$DOMAINS_FILE" "$BACKUP_FILE"
    PREV_COUNT=$(wc -l < "$DOMAINS_FILE")
    log "Backed up existing file ($PREV_COUNT domains)"
fi

# Fetch new list
if curl -fsSL "$SOURCE_URL" -o "$DOMAINS_FILE.tmp"; then
    NEW_COUNT=$(wc -l < "$DOMAINS_FILE.tmp")

    # Validate the download (ensure it's not empty or error page)
    if [[ $NEW_COUNT -gt 100 ]]; then
        mv "$DOMAINS_FILE.tmp" "$DOMAINS_FILE"
        log "SUCCESS: Updated domains.txt ($NEW_COUNT domains)"

        if [[ -n "$PREV_COUNT" ]]; then
            DIFF=$((NEW_COUNT - PREV_COUNT))
            if [[ $DIFF -gt 0 ]]; then
                log "Added $DIFF new domains"
            elif [[ $DIFF -lt 0 ]]; then
                log "Removed $((DIFF * -1)) domains"
            fi
        fi
    else
        log "ERROR: Downloaded file too small ($NEW_COUNT lines), keeping backup"
        rm -f "$DOMAINS_FILE.tmp"
        [[ -f "$BACKUP_FILE" ]] && cp "$BACKUP_FILE" "$DOMAINS_FILE"
        exit 1
    fi
else
    log "ERROR: Failed to download from $SOURCE_URL"
    rm -f "$DOMAINS_FILE.tmp"
    exit 1
fi

log "Domain update complete"
