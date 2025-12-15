"""
Discovery module for subdomain enumeration and tech detection.
"""

from .predict_subdomains import main as predict_subdomains_cli

__all__ = ['predict_subdomains_cli']
