#!/usr/bin/env python3
"""
Enhanced Rate Limiter for Real External Data Sources
Ensures we get authentic data while respecting API limits
"""

import time
import threading
import logging
from collections import defaultdict, deque
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

class RealDataRateLimiter:
    """Rate limiter specifically designed for real external data sources"""
    
    def __init__(self):
        self.locks = defaultdict(threading.RLock)
        self.call_history = defaultdict(deque)
        
        # Rate limits for different real data sources
        self.limits = {
            'ip-api.com': {'calls': 45, 'window': 60},  # 45 calls per minute
            'ipapi.co': {'calls': 1000, 'window': 86400},  # 1000 calls per day
            'api.stopforumspam.org': {'calls': 10000, 'window': 86400},  # 10k per day
            'internetdb.shodan.io': {'calls': 100, 'window': 60},  # 100 per minute
            'api.open-meteo.com': {'calls': 10000, 'window': 86400},  # 10k per day
            'api.exchangerate-api.com': {'calls': 1500, 'window': 86400},  # 1500 per day
            'api.bgpview.io': {'calls': 1000, 'window': 86400},  # 1000 per day
            'whois': {'calls': 50, 'window': 3600},  # 50 whois calls per hour
            'team_cymru': {'calls': 100, 'window': 3600}  # 100 per hour
        }
    
    def can_make_request(self, service_name: str) -> bool:
        """Check if we can make a request to the service"""
        if service_name not in self.limits:
            return True
            
        with self.locks[service_name]:
            limit_info = self.limits[service_name]
            calls_allowed = limit_info['calls']
            window_seconds = limit_info['window']
            
            now = datetime.now()
            cutoff_time = now - timedelta(seconds=window_seconds)
            
            # Remove old requests outside the window
            while (self.call_history[service_name] and 
                   self.call_history[service_name][0] < cutoff_time):
                self.call_history[service_name].popleft()
            
            # Check if we're within limits
            current_calls = len(self.call_history[service_name])
            return current_calls < calls_allowed
    
    def record_request(self, service_name: str):
        """Record that we made a request to the service"""
        if service_name in self.limits:
            with self.locks[service_name]:
                self.call_history[service_name].append(datetime.now())
    
    def wait_if_needed(self, service_name: str) -> bool:
        """Wait if we need to respect rate limits, returns True if we can proceed"""
        if not self.can_make_request(service_name):
            # Calculate wait time
            if service_name in self.limits:
                window_seconds = self.limits[service_name]['window']
                
                # For short windows (< 5 minutes), wait briefly
                if window_seconds <= 300:
                    wait_time = min(window_seconds / 10, 30)  # Max 30 seconds
                    logger.info(f"Rate limiting {service_name}: waiting {wait_time:.1f}s")
                    time.sleep(wait_time)
                    return self.can_make_request(service_name)
                else:
                    # For longer windows, skip this call
                    logger.warning(f"Rate limit exceeded for {service_name}, skipping")
                    return False
            return False
        return True

# Global rate limiter instance
real_data_rate_limiter = RealDataRateLimiter()

def rate_limited_request(service_name: str):
    """Decorator for rate-limited external API calls"""
    def decorator(func):
        def wrapper(*args, **kwargs):
            if real_data_rate_limiter.wait_if_needed(service_name):
                real_data_rate_limiter.record_request(service_name)
                return func(*args, **kwargs)
            else:
                logger.warning(f"Rate limit blocked request to {service_name}")
                return None
        return wrapper
    return decorator