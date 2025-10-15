#!/usr/bin/env python3
"""
USER AGENT PARSING MODULE
Parse user agent strings to extract device, browser, and OS information
"""

from typing import Dict, Any
import re

class UserAgentParser:
    """Parse user agent strings for device, browser, and OS detection"""
    
    def __init__(self):
        # Browser detection patterns
        self.browsers = {
            'chrome': r'Chrome/(\d+)',
            'firefox': r'Firefox/(\d+)',
            'safari': r'Version/(\d+).*Safari',
            'edge': r'Edg/(\d+)',
            'opera': r'OPR/(\d+)',
            'ie': r'MSIE (\d+)|Trident.*rv:(\d+)'
        }
        
        # OS detection patterns
        self.operating_systems = {
            'windows': r'Windows NT ([\d.]+)',
            'macos': r'Mac OS X ([\d_]+)',
            'ios': r'iPhone OS ([\d_]+)|iPad.*OS ([\d_]+)',
            'android': r'Android ([\d.]+)',
            'linux': r'Linux',
            'chromeos': r'CrOS'
        }
        
        # Device type patterns
        self.devices = {
            'mobile': r'Mobile|iPhone|iPod|Android.*Mobile',
            'tablet': r'iPad|Android(?!.*Mobile)|Tablet',
            'desktop': r'Windows|Macintosh|Linux'
        }
    
    def parse(self, user_agent: str) -> Dict[str, Any]:
        """
        Parse user agent string
        
        Args:
            user_agent: User agent string from HTTP headers
            
        Returns:
            Dictionary with device_type, browser, OS, and versions
        """
        
        if not user_agent:
            return {
                'device_type': 'unknown',
                'browser_name': 'unknown',
                'browser_version': 'unknown',
                'os_name': 'unknown',
                'os_version': 'unknown',
                'is_mobile': False,
                'is_tablet': False,
                'is_desktop': False,
                'is_bot': False
            }
        
        ua_lower = user_agent.lower()
        
        # Detect bot/crawler
        bot_patterns = ['bot', 'crawler', 'spider', 'scraper', 'curl', 'wget', 'python-requests']
        is_bot = any(pattern in ua_lower for pattern in bot_patterns)
        
        # Detect device type
        device_type = 'desktop'  # default
        is_mobile = False
        is_tablet = False
        is_desktop = False
        
        if re.search(self.devices['mobile'], user_agent, re.I):
            device_type = 'mobile'
            is_mobile = True
        elif re.search(self.devices['tablet'], user_agent, re.I):
            device_type = 'tablet'
            is_tablet = True
        elif re.search(self.devices['desktop'], user_agent, re.I):
            device_type = 'desktop'
            is_desktop = True
        
        # Detect browser
        browser_name = 'unknown'
        browser_version = 'unknown'
        
        for browser, pattern in self.browsers.items():
            match = re.search(pattern, user_agent, re.I)
            if match:
                browser_name = browser
                # Safely extract version from groups
                try:
                    browser_version = match.group(1) if match.group(1) else (match.group(2) if match.lastindex and match.lastindex > 1 else 'unknown')
                except (IndexError, AttributeError):
                    browser_version = 'unknown'
                break
        
        # Detect OS
        os_name = 'unknown'
        os_version = 'unknown'
        
        for os, pattern in self.operating_systems.items():
            match = re.search(pattern, user_agent, re.I)
            if match:
                os_name = os
                # Safely extract version from groups
                try:
                    os_version = match.group(1) if match.group(1) else (match.group(2) if match.lastindex and match.lastindex > 1 else 'unknown')
                except (IndexError, AttributeError):
                    os_version = 'unknown'
                if os_name == 'macos' and os_version != 'unknown':
                    os_version = os_version.replace('_', '.')
                break
        
        return {
            'device_type': device_type,
            'browser_name': browser_name,
            'browser_version': browser_version,
            'os_name': os_name,
            'os_version': os_version,
            'is_mobile': is_mobile,
            'is_tablet': is_tablet,
            'is_desktop': is_desktop,
            'is_bot': is_bot,
            'user_agent': user_agent
        }

# Global instance
user_agent_parser = UserAgentParser()
