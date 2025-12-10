"""
Proxy management for React2Shell scanner
"""

import queue
import threading
import concurrent.futures
from typing import Optional, List, Dict, Any
import requests

from ..utils.validators import mask_credentials


class ProxyManager:
    """Manages proxy rotation with health checks or single rotating endpoint"""
    
    def __init__(
        self,
        proxy_file: Optional[str] = None,
        proxy_list: Optional[List[str]] = None,
        proxy_url: Optional[str] = None,
        check_health: bool = True
    ):
        """
        Initialize proxy manager
        
        Args:
            proxy_file: Path to proxy file
            proxy_list: List of proxy URLs
            proxy_url: Single rotating proxy endpoint (e.g., Webshare.io)
            check_health: Whether to perform health checks on proxy list
        """
        self.proxies: List[str] = []
        self._proxy_queue: queue.Queue = queue.Queue()  # Thread-safe queue
        self._proxy_lock = threading.Lock()  # Lock for proxy list operations
        self.dead_proxies: set = set()
        self._dead_lock = threading.Lock()  # Lock for dead proxies set
        self.check_health = check_health
        self.rotating_proxy: Optional[str] = None  # Single rotating endpoint
        
        # Support for Webshare.io rotating proxy endpoint (easier option)
        if proxy_url:
            self.rotating_proxy = proxy_url
            print(f"[+] Using rotating proxy endpoint: {mask_credentials(proxy_url)}")
            return
        
        # Load proxies from file or list (backward compatibility)
        if proxy_file:
            self.load_from_file(proxy_file)
        elif proxy_list:
            self.proxies = proxy_list
        
        # Initialize thread-safe queue
        self._refill_queue()
        
        # Health check if enabled (only for proxy lists, not rotating endpoint)
        if self.check_health and self.proxies:
            print(f"[*] Checking health of {len(self.proxies)} proxies...")
            self.health_check_all()
    
    def _refill_queue(self) -> None:
        """Refill the proxy queue from the proxy list (thread-safe)"""
        with self._proxy_lock:
            # Clear existing queue
            while not self._proxy_queue.empty():
                try:
                    self._proxy_queue.get_nowait()
                except queue.Empty:
                    break
            # Add all proxies
            for proxy in self.proxies:
                self._proxy_queue.put(proxy)
    
    def load_from_file(self, filename: str) -> None:
        """
        Load proxies from file (Webshare.io format)
        
        Supports multiple formats:
        - Format 1: host:port:username:password
        - Format 2: username:password@host:port
        - Format 3: http://username:password@host:port
        """
        try:
            with open(filename, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    
                    if line.startswith('http://') or line.startswith('https://'):
                        # Format 3
                        self.proxies.append(line)
                    elif '@' in line:
                        # Format 2: username:password@host:port
                        try:
                            auth, server = line.split('@', 1)
                            if not auth or not server:
                                print(f"[!] Warning: Invalid proxy format (empty auth or server): {line[:50]}")
                                continue
                            proxy_url = f"http://{auth}@{server}"
                            self.proxies.append(proxy_url)
                        except ValueError as e:
                            print(f"[!] Warning: Error parsing proxy line: {line[:50]} - {str(e)}")
                            continue
                    elif line.count(':') == 3:
                        # Format 1: host:port:username:password
                        parts = line.split(':')
                        if len(parts) != 4:
                            print(f"[!] Warning: Invalid proxy format (expected 4 parts, got {len(parts)}): {line[:50]}")
                            continue
                        host, port, username, password = parts
                        proxy_url = f"http://{username}:{password}@{host}:{port}"
                        self.proxies.append(proxy_url)
                    else:
                        # Assume it's already in correct format or host:port
                        if line.count(':') == 1:
                            proxy_url = f"http://{line}"
                        else:
                            proxy_url = line
                        self.proxies.append(proxy_url)
            
            print(f"[+] Loaded {len(self.proxies)} proxies from {filename}")
        
        except Exception as e:
            print(f"[!] Error loading proxies: {str(e)}")
    
    def health_check_proxy(self, proxy_url: str, timeout: int = 10) -> bool:
        """
        Check if a single proxy is alive
        
        Args:
            proxy_url: Proxy URL to test
            timeout: Request timeout in seconds
            
        Returns:
            True if proxy is alive, False otherwise
        """
        test_urls = [
            'http://httpbin.org/ip',
            'http://api.ipify.org?format=json',
            'https://www.google.com'
        ]
        
        proxies = {
            'http': proxy_url,
            'https': proxy_url
        }
        
        for test_url in test_urls:
            try:
                response = requests.get(
                    test_url,
                    proxies=proxies,
                    timeout=timeout,
                    verify=False
                )
                
                if response.status_code == 200:
                    return True
            
            except Exception:
                continue
        
        return False
    
    def health_check_all(self) -> None:
        """Check health of all proxies (thread-safe)"""
        alive_proxies = []
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            future_to_proxy = {
                executor.submit(self.health_check_proxy, proxy): proxy
                for proxy in self.proxies
            }
            
            for future in concurrent.futures.as_completed(future_to_proxy):
                proxy = future_to_proxy[future]
                try:
                    if future.result():
                        alive_proxies.append(proxy)
                        print(f"  [OK] {mask_credentials(proxy)} - OK")
                    else:
                        with self._dead_lock:
                            self.dead_proxies.add(proxy)
                        print(f"  [X] {mask_credentials(proxy)} - DEAD")
                except Exception as e:
                    with self._dead_lock:
                        self.dead_proxies.add(proxy)
                    print(f"  [X] {mask_credentials(proxy)} - ERROR: {type(e).__name__}")
        
        with self._proxy_lock:
            self.proxies = alive_proxies
        self._refill_queue()
        
        with self._dead_lock:
            dead_count = len(self.dead_proxies)
        print(f"[+] Health check complete: {len(alive_proxies)}/{len(alive_proxies) + dead_count} proxies alive")
    
    def get_proxy(self) -> Optional[Dict[str, str]]:
        """
        Get next proxy in rotation or return rotating endpoint (thread-safe)

        Returns:
            Proxy dict with 'http' and 'https' keys, or None if no proxies available
        """
        # If using rotating endpoint, always return the same URL (it rotates automatically)
        if self.rotating_proxy:
            return {
                'http': self.rotating_proxy,
                'https': self.rotating_proxy
            }

        # Otherwise, use proxy list rotation with thread-safe operations
        with self._proxy_lock:
            try:
                proxy = self._proxy_queue.get_nowait()
                # Put it back at the end for rotation
                self._proxy_queue.put(proxy)
                return {
                    'http': proxy,
                    'https': proxy
                }
            except queue.Empty:
                # Refill queue if empty and proxies available
                if not self.proxies:
                    return None
                # Refill without lock since we already hold it
                while not self._proxy_queue.empty():
                    try:
                        self._proxy_queue.get_nowait()
                    except queue.Empty:
                        break
                for p in self.proxies:
                    self._proxy_queue.put(p)
                # Try again after refill
                try:
                    proxy = self._proxy_queue.get_nowait()
                    self._proxy_queue.put(proxy)
                    return {
                        'http': proxy,
                        'https': proxy
                    }
                except queue.Empty:
                    return None
    
    def mark_dead(self, proxy_dict: Optional[Dict[str, str]]) -> None:
        """
        Mark a proxy as dead and remove from rotation (thread-safe, not used for rotating endpoints)
        
        Args:
            proxy_dict: Proxy dict with 'http' and/or 'https' keys
        """
        if not proxy_dict:
            return
        
        # Don't mark rotating endpoint as dead - it's managed by the service
        if self.rotating_proxy:
            return
        
        proxy_url = proxy_dict.get('http') or proxy_dict.get('https')
        
        with self._proxy_lock:
            if proxy_url in self.proxies:
                self.proxies.remove(proxy_url)
                with self._dead_lock:
                    self.dead_proxies.add(proxy_url)
                print(f"[!] Marked proxy as dead: {mask_credentials(proxy_url)}")
        
        # Refill the queue without the dead proxy
        self._refill_queue()

