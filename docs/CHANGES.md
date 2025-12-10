# CHANGES.md

This file tracks major changes and features in the React2Shell scanner project.

## [Unreleased] - Major Refactoring (December 2025)

### Refactoring Overview
Complete modular refactoring of the codebase to improve maintainability, testability, and organization following CURSOR_RULES best practices.

### New Project Structure
```
React2Shell/
├── src/
│   ├── scanner/          # Core scanning functionality
│   │   ├── payloads.py   # RCE payload generation
│   │   ├── os_fingerprint.py  # OS detection
│   │   ├── constants.py  # Scanner constants
│   │   └── ...
│   ├── cve/              # CVE correlation
│   ├── reporting/        # Report generation
│   ├── discovery/        # Subdomain/tech discovery
│   └── utils/            # Shared utilities
│       ├── config.py     # Configuration management
│       ├── logger.py     # Logging utilities
│       ├── validators.py # Input validation
│       ├── network.py    # Network utilities
│       ├── cache.py      # Response caching
│       └── trackers.py   # State tracking
├── scripts/              # Shell scripts
│   ├── fast_scan.sh
│   └── scan_program.sh
├── config/               # Configuration files
├── docs/                 # Documentation
└── ...
```

### Key Improvements

#### 1. Modular Architecture
- **Separation of Concerns**: Each module has a single, well-defined responsibility
- **Feature-Based Organization**: Code organized by feature/domain, not by technical type
- **High Cohesion, Loose Coupling**: Related code grouped together, minimal dependencies

#### 2. Code Quality
- **Type Hints**: All functions include type hints (Python 3.11+)
- **DRY Principle**: Eliminated code duplication, extracted common patterns
- **KISS Principle**: Simplified complex functions, reduced nesting
- **Single Responsibility**: Each function/class does one thing well

#### 3. Configuration Management
- Centralized configuration in `src/utils/config.py`
- Environment variable support
- Type-safe configuration with dataclasses

#### 4. Utilities Module
- **config.py**: Centralized configuration management
- **logger.py**: Tee-style logging (console + file)
- **validators.py**: Input validation and credential masking
- **network.py**: Network utilities (IP detection)
- **cache.py**: Response caching with TTL
- **trackers.py**: Dead host tracking and request counting

#### 5. Scanner Modules
- **payloads.py**: RCE payload generation and testing
- **os_fingerprint.py**: OS detection and version extraction
- **constants.py**: Centralized constants and patterns

### Migration Notes

#### For Users
- **No Breaking Changes**: CLI interface remains the same
- **Same Functionality**: All features preserved
- **Improved Performance**: Better code organization may improve maintainability

#### For Developers
- **Easier Testing**: Modular structure enables unit testing
- **Better IDE Support**: Clear module boundaries improve autocomplete
- **Easier Extension**: New features can be added to appropriate modules

### Files Refactored (Completed)

1. **react_scanner_proxy.py** (5500+ lines) → Multiple modules:
   - `src/scanner/payloads.py` - Payload generation
   - `src/scanner/os_fingerprint.py` - OS detection
   - `src/scanner/client.py` - HTTP client
   - `src/scanner/proxy_manager.py` - Proxy management
   - `src/scanner/scanner.py` - Main scanner class
   - `src/scanner/detector.py` - Vulnerability detection
   - `src/scanner/waf_detector.py` - WAF detection
   - `src/scanner/auth_bypass.py` - Auth bypass
   - `src/scan.py` - CLI entry point

2. **cve_correlator.py** → `src/cve/` modules:
   - `src/cve/correlator.py` - CVE correlation logic
   - `src/cve/nvd_client.py` - NVD API client
   - `src/cve/database.py` - Local CVE database

3. **analyze_results.py** → `src/reporting/` modules:
   - `src/reporting/generator.py` - Report generation
   - `src/reporting/analyzer.py` - Result analysis
   - `src/reporting/cli.py` - CLI entry point

**Status:** All old files have been removed. Migration to modular architecture is complete.
- [x] Update shell scripts to use new module paths
- [ ] Create comprehensive documentation

### Benefits

1. **Maintainability**: Easier to find and modify code
2. **Testability**: Modules can be tested independently
3. **Readability**: Clear structure shows project organization
4. **Scalability**: Easy to add new features without bloating existing files
5. **Collaboration**: Multiple developers can work on different modules

---

## v2.27.1 - Bug Fixes and Documentation Cleanup

### Changes
- Fixed shell scripts to use new modular paths (marked complete)
- Removed unused refactoring documentation files
- Updated documentation references
- Code improvements and bug fixes in correlator, scanner, and proxy manager

---

## v2.27.0 - Project Structure Improvements

### Changes
- Completed modular refactoring migration
- Updated shell scripts to use new module paths
- Documentation improvements

---

## v2.26.0 - Enhanced Fingerprinting & Statistics

### Features
- Enhanced WAF fingerprinting: Detects 10+ WAF types
- Cloud provider fingerprinting: Detects AWS, Google Cloud, Azure, and 15+ other providers
- WAF bypass block tracking
- Auth bypass block tracking
- Comprehensive statistics in scan summaries

---

## v2.25.0 - OS Fingerprinting Enhancements

### Features
- OS fingerprinting with version detection (Windows Server, Ubuntu, Debian, CentOS)
- OS counting in scan summaries
- NVD OS vulnerability correlation

---

## v2.24.0 - Proxy IP Tracking

### Features
- Proxy IP tracking: Captures exit node IP for each vulnerability detection
- Enhanced reproduction steps with manual verification process

---

## v2.23.0 - Enhanced Logging

### Features
- Enhanced logging: Shows NVD API key (masked) and Callback URL at scan start
- Detailed scan activity logging
- Improved visibility of scan actions

---

## v2.19 - Aggressive Mode (Default)

### Features
- Active RCE payload testing with OS fingerprinting (enabled by default)
- Multiple payload variants (Assetnote, lachlan2k POCs, PowerShell)
- Auto-detect Windows/Linux and use appropriate payloads
- WAF bypass with junk data prepending (128KB default)
- Stop-on-RCE - scanning stops immediately when RCE confirmed
- Callback verification support
- CVE correlation now ON by default

