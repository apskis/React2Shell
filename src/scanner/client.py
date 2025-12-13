"""
HTTP client for React2Shell scanner with proxy support
"""

import time
import random
import requests
import urllib3
from typing import Optional, Dict, Any
from urllib.parse import urlparse

from ..utils.cache import ResponseCache
from ..utils.trackers import DeadHostTracker
from ..scanner.proxy_manager import ProxyManager


# Suppress SSL warnings when verification is disabled
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# Request configuration constants
MAX_RETRIES = 3
RETRY_DELAY_SECONDS = 2
DEFAULT_RATE_LIMIT_WAIT = 60
MAX_RATE_LIMIT_WAIT = 300  # 5 minutes cap


class HTTPClient:
    """HTTP client with proxy support, caching, and retry logic"""

    # User agents for randomization
    USER_AGENTS = [
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36',
    ]
    
    def __init__(
        self,
        proxy_manager: Optional[ProxyManager] = None,
        timeout: int = 20,
        verify_ssl: bool = False,
        ca_cert: Optional[str] = None,
        delay: float = 1.0,
        random_delay: bool = True,
        response_cache: Optional[ResponseCache] = None,
        dead_host_tracker: Optional[DeadHostTracker] = None,
        skip_internal: bool = True,
        verbose: bool = False
    ):
        """
        Initialize HTTP client
        
        Args:
            proxy_manager: Proxy manager instance
            timeout: Request timeout in seconds
            verify_ssl: Whether to verify SSL certificates
            ca_cert: Path to custom CA certificate bundle
            delay: Base delay between requests
            random_delay: Whether to add random delay
            response_cache: Response cache instance
            dead_host_tracker: Dead host tracker instance
            skip_internal: Whether to skip internal domains
            verbose: Whether to log verbosely
        """
        self.proxy_manager = proxy_manager
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.ca_cert = ca_cert
        self.delay = delay
        self.random_delay = random_delay
        self.response_cache = response_cache
        self.dead_host_tracker = dead_host_tracker
        self.skip_internal = skip_internal
        self.verbose = verbose
        
        # Statistics
        self._cache_hits = 0
        self._skipped_dead = 0
        self._skipped_internal = 0
        self._proxy_blocked_count = 0
    
    def get_random_user_agent(self) -> str:
        """
        Get random user agent
        
        Returns:
            Random user agent string
        """
        return random.choice(self.USER_AGENTS)
    
    def make_request(
        self,
        url: str,
        method: str = 'GET',
        use_cache: bool = False,
        **kwargs
    ) -> Optional[requests.Response]:
        """
        Make HTTP request with proxy rotation, delays, and retries
        
        Args:
            url: URL to request
            method: HTTP method (GET, POST, etc.)
            use_cache: Whether to use response cache
            **kwargs: Additional request arguments
            
        Returns:
            Response object or None if request failed
        """
        # Extract host for dead host tracking
        try:
            parsed = urlparse(url)
            host = parsed.netloc
        except Exception:
            host = url
        
        # Check if host is already marked as dead
        if self.dead_host_tracker and self.dead_host_tracker.is_dead(host):
            self._skipped_dead += 1
            return None
        
        # Check if this is an internal domain that should be skipped
        if (self.skip_internal and 
            self.dead_host_tracker and 
            self.dead_host_tracker.is_internal(host)):
            self._skipped_internal += 1
            if self.verbose:
                print(f"[INFO] Skipping internal domain: {host}")
            return None
        
        # Check cache for GET requests
        if use_cache and method.upper() == 'GET' and self.response_cache:
            cached = self.response_cache.get(url)
            if cached:
                self._cache_hits += 1
                return cached
        
        # Apply delay with optional randomization
        base_delay = self.delay
        if self.random_delay:
            delay_time = base_delay + random.uniform(0, 1)
        else:
            delay_time = base_delay
        
        time.sleep(delay_time)
        
        # Get proxy if available
        proxies = None
        if self.proxy_manager:
            proxies = self.proxy_manager.get_proxy()
        
        # Set random user agent
        headers = kwargs.get('headers', {})
        headers['User-Agent'] = self.get_random_user_agent()
        kwargs['headers'] = headers
        
        # Add proxies to kwargs
        if proxies:
            kwargs['proxies'] = proxies
        
        # Set SSL verification with CA cert support
        if self.ca_cert:
            kwargs['verify'] = self.ca_cert
            if self.verbose:
                print(f"[INFO] Using custom CA cert: {self.ca_cert}")
        elif self.verify_ssl:
            kwargs['verify'] = True
        else:
            kwargs['verify'] = False
        
        # Set timeout
        kwargs.setdefault('timeout', self.timeout)
        
        # Make request with retry logic
        for attempt in range(MAX_RETRIES):
            try:
                if method.upper() == 'GET':
                    response = requests.get(url, **kwargs)
                elif method.upper() == 'POST':
                    response = requests.post(url, **kwargs)
                elif method.upper() == 'HEAD':
                    response = requests.head(url, **kwargs)
                else:
                    raise ValueError(f"Unsupported method: {method}")
                
                # Check for rate limiting - respect Retry-After header
                if response.status_code == 429:
                    retry_after = response.headers.get('Retry-After')
                    if retry_after:
                        try:
                            wait_time = int(retry_after)
                        except ValueError:
                            wait_time = DEFAULT_RATE_LIMIT_WAIT
                        wait_time = min(wait_time, MAX_RATE_LIMIT_WAIT)
                    else:
                        wait_time = DEFAULT_RATE_LIMIT_WAIT
                    if self.verbose:
                        print(f"[WARN] Rate limited on {url}, waiting {wait_time}s...")
                    time.sleep(wait_time)
                    continue
                
                # Check for PROXY-LEVEL 403 (distinct from application 403)
                if response.status_code == 403 and proxies:
                    try:
                        response_text = response.text.lower()
                        proxy_block_indicators = [
                            'client_connect_forbidden_host',
                            'forbidden by proxy',
                            'proxy connection refused',
                            'cannot be accessed via',
                            'blocked by proxy',
                            'proxy_connection_refused',
                        ]
                        for indicator in proxy_block_indicators:
                            if indicator in response_text:
                                if self.dead_host_tracker:
                                    self.dead_host_tracker.mark_proxy_blocked(host, indicator)
                                if self.verbose:
                                    print(f"[WARN] PROXY BLOCKED: {host} - {indicator}")
                                self._proxy_blocked_count += 1
                                return None
                    except Exception:
                        pass
                
                # Cache successful response if caching enabled
                if use_cache and self.response_cache and response.status_code == 200:
                    self.response_cache.set(url, response)
                
                return response
            
            except requests.exceptions.SSLError as e:
                error_str = str(e)
                is_internal = (self.dead_host_tracker and 
                              self.dead_host_tracker.is_internal(host))
                
                if 'WRONG_VERSION_NUMBER' in error_str:
                    if self.verbose:
                        print(f"[WARN] SSL version mismatch on {host}")
                    if is_internal and self.dead_host_tracker:
                        self.dead_host_tracker.mark_dead(host, "SSL_WRONG_VERSION")
                        return None
                elif 'CERTIFICATE_VERIFY_FAILED' in error_str:
                    if self.verbose:
                        print(f"[WARN] SSL cert verification failed on {host}")
                elif 'TLSV1_ALERT_INTERNAL_ERROR' in error_str:
                    if self.verbose:
                        print(f"[WARN] TLS handshake failed on {host}")
                    if is_internal and self.dead_host_tracker:
                        self.dead_host_tracker.mark_dead(host, "TLS_INTERNAL_ERROR")
                        return None
                
                if attempt < MAX_RETRIES - 1:
                    time.sleep(RETRY_DELAY_SECONDS)
                    continue

            except requests.exceptions.ProxyError as e:
                error_str = str(e).lower()
                proxy_block_indicators = [
                    'client_connect_forbidden_host',
                    'forbidden by proxy',
                    'cannot be accessed via',
                ]
                is_proxy_block = False
                for indicator in proxy_block_indicators:
                    if indicator in error_str:
                        if self.dead_host_tracker:
                            self.dead_host_tracker.mark_proxy_blocked(host, indicator)
                        if self.verbose:
                            print(f"[WARN] PROXY BLOCKED: {host} - {indicator}")
                        self._proxy_blocked_count += 1
                        is_proxy_block = True
                        break
                
                if is_proxy_block:
                    return None
                
                if self.verbose:
                    print(f"[WARN] Proxy error (attempt {attempt + 1}/{MAX_RETRIES})")
                if self.proxy_manager and proxies:
                    self.proxy_manager.mark_dead(proxies)
                    proxies = self.proxy_manager.get_proxy()
                    kwargs['proxies'] = proxies
                
                if attempt < MAX_RETRIES - 1:
                    time.sleep(RETRY_DELAY_SECONDS)
                    continue

            except requests.exceptions.Timeout:
                if self.verbose:
                    print(f"[WARN] Timeout (attempt {attempt + 1}/{MAX_RETRIES})")
                if attempt < MAX_RETRIES - 1:
                    time.sleep(RETRY_DELAY_SECONDS)
                    continue
            
            except requests.exceptions.ConnectionError as e:
                error_str = str(e)
                is_internal = (self.dead_host_tracker and 
                              self.dead_host_tracker.is_internal(host))
                
                if 'Connection refused' in error_str or 'ConnectTimeoutError' in error_str:
                    if self.verbose:
                        print(f"[WARN] Connection refused on {host}")
                    if self.dead_host_tracker:
                        self.dead_host_tracker.mark_dead(host, "CONNECTION_REFUSED")
                    return None
                elif 'WRONG_VERSION_NUMBER' in error_str or 'SSLError' in error_str:
                    if self.verbose:
                        print(f"[WARN] Connection SSL error on {host}")
                    if is_internal and self.dead_host_tracker:
                        self.dead_host_tracker.mark_dead(host, "SSL_CONNECTION_ERROR")
                        return None
                elif 'Name or service not known' in error_str or 'getaddrinfo failed' in error_str:
                    if self.verbose:
                        print(f"[WARN] DNS resolution failed for {host}")
                    if self.dead_host_tracker:
                        self.dead_host_tracker.mark_dead(host, "DNS_FAILED")
                    return None
                
                if attempt < MAX_RETRIES - 1:
                    time.sleep(RETRY_DELAY_SECONDS)
                    continue

            except Exception as e:
                if self.verbose:
                    print(f"[WARN] Request error: {str(e)[:80]}")
                if attempt < MAX_RETRIES - 1:
                    time.sleep(RETRY_DELAY_SECONDS)
                    continue
        
        return None
    
    def get_stats(self) -> Dict[str, int]:
        """
        Get client statistics
        
        Returns:
            Dictionary with statistics
        """
        return {
            'cache_hits': self._cache_hits,
            'skipped_dead': self._skipped_dead,
            'skipped_internal': self._skipped_internal,
            'proxy_blocked': self._proxy_blocked_count,
        }

