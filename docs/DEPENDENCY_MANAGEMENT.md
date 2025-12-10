# Dependency Management - React2Shell

## Overview

React2Shell uses both `pyproject.toml` and `requirements.txt` for dependency management. This document explains why and how to use each.

## Files

### `pyproject.toml` (Source of Truth)
- **Purpose**: Modern Python packaging standard (PEP 517/518)
- **Contains**: Project metadata, dependencies, entry points, tool configurations
- **Use for**: Package installation (`pip install -e .`), distribution, development

### `requirements.txt` (Convenience)
- **Purpose**: Quick dependency installation without package setup
- **Contains**: Production dependencies only
- **Use for**: Quick setup, CI/CD pipelines, users who don't need package installation

### `requirements-dev.txt` (Development)
- **Purpose**: Development and testing dependencies
- **Contains**: pytest, black, flake8, mypy, etc.
- **Use for**: Development setup, testing, code quality tools

## Why Keep Both?

### ✅ Keep `requirements.txt` Because:

1. **User Convenience**
   - Many users are familiar with `pip install -r requirements.txt`
   - Quick setup without understanding package structure
   - Works immediately without package installation

2. **CI/CD Compatibility**
   - Many CI/CD systems expect `requirements.txt`
   - Easier integration with existing pipelines
   - No need to install package in CI

3. **Backward Compatibility**
   - Works with older Python tooling
   - Some deployment systems prefer requirements.txt
   - Docker builds often use requirements.txt

4. **Documentation**
   - Clear list of production dependencies
   - Easy to read and understand
   - Standard in Python projects

### ✅ Use `pyproject.toml` Because:

1. **Modern Standard**
   - PEP 517/518 compliant
   - Future-proof packaging
   - Better tooling support

2. **Package Installation**
   - Proper entry points
   - Version management
   - Distribution ready

3. **Development Tools**
   - Integrated tool configurations
   - Better IDE support
   - Comprehensive project metadata

## Usage Examples

### Quick Setup (requirements.txt)
```bash
# Just install dependencies
pip install -r requirements.txt
python -m src.scan -u https://target.com
```

### Package Installation (pyproject.toml)
```bash
# Install as package with entry points
pip install -e .
react2shell -u https://target.com
# Or still works:
python -m src.scan -u https://target.com
```

### Development Setup
```bash
# Install package + dev dependencies
pip install -e ".[dev]"
# Or separately:
pip install -r requirements.txt
pip install -r requirements-dev.txt
```

## Keeping Dependencies in Sync

**Source of Truth:** `pyproject.toml`

When updating dependencies:
1. Update `pyproject.toml` first
2. Update `requirements.txt` to match
3. Update `requirements-dev.txt` if needed

**Note:** In the future, you could generate `requirements.txt` from `pyproject.toml`:
```bash
# Generate requirements.txt from pyproject.toml (if using pip-tools)
pip-compile pyproject.toml
```

## Best Practice Recommendation

**Keep both files** for maximum compatibility and user convenience:
- `pyproject.toml` = Source of truth, modern standard
- `requirements.txt` = Convenience, compatibility
- `requirements-dev.txt` = Development tools

This approach:
- ✅ Supports both modern and traditional workflows
- ✅ Maximum compatibility
- ✅ User-friendly
- ✅ CI/CD friendly
- ✅ Follows Python community practices

## Summary

| File | Purpose | When to Use |
|------|---------|-------------|
| `pyproject.toml` | Package configuration | Package installation, distribution |
| `requirements.txt` | Quick dependency install | Quick setup, CI/CD, Docker |
| `requirements-dev.txt` | Development tools | Development, testing, code quality |

**Recommendation:** Keep all three files for maximum flexibility and compatibility.

