#!/usr/bin/env python3
"""
ADVANCED FREE FEATURES
5G, Satellite, IoT detection and more - all free
"""

import re
from typing import Dict, Any
from datetime import datetime
import logging

logger = logging.getLogger(__name__)

class AdvancedDetector:
    def __init__(self):
        # 5G carriers and their identifiable patterns
        self.carriers_5g = {
            'Verizon': ['verizon', '5g home', 'fios'],
            'T-Mobile': ['t-mobile', 'sprint', '5g uc'],
            'AT&T': ['att', 'at&t', '5g+'],
            'Vodafone': ['vodafone', '5g'],
            'China Mobile': ['chinamobile', '5g'],
            'Reliance Jio': ['jio', 'reliance'],
            'SK Telecom': ['sk telecom', 'skt'],
            'NTT Docomo': ['docomo', 'ntt']
        }
        
        # Satellite internet providers
        self.satellite_providers = {
            'Starlink': ['starlink', 'spacex'],
            'HughesNet': ['hughesnet', 'hughes'],
            'Viasat': ['viasat', 'exede'],
            'OneWeb': ['oneweb'],
            'Amazon Kuiper': ['kuiper']
        }
        
        # IoT device patterns
        self.iot_patterns = {
            'smart_home': ['nest', 'alexa', 'google home', 'smart'],
            'security_camera': ['camera', 'hikvision', 'dahua', 'axis'],
            'industrial': ['scada', 'plc', 'industrial'],
            'automotive': ['tesla', 'car', 'vehicle'],
            'wearable': ['watch', 'fitbit', 'garmin']
        }
    
    def detect_5g(self, isp: str, carrier: str = None) -> Dict[str, Any]:
        """Detect 5G network"""
        is_5g = False
        detected_carrier = None
        confidence = 0
        
        # Check ISP/carrier name for 5G indicators
        search_text = (isp or '').lower() + ' ' + (carrier or '').lower()
        
        if '5g' in search_text:
            is_5g = True
            confidence = 80
        
        # Check against known 5G carriers
        for carrier_name, patterns in self.carriers_5g.items():
            if any(pattern in search_text for pattern in patterns):
                detected_carrier = carrier_name
                if '5g' in search_text:
                    is_5g = True
                    confidence = 95
                else:
                    confidence = 60  # Carrier known for 5G, but not explicitly mentioned
                break
        
        return {
            'is_5g': is_5g,
            'network_generation': '5G' if is_5g else '4G/LTE',
            'carrier': detected_carrier,
            'confidence': confidence,
            'detection_method': 'pattern_matching',
            'timestamp': datetime.utcnow().isoformat() + 'Z'
        }
    
    def detect_satellite(self, isp: str, hostname: str = None) -> Dict[str, Any]:
        """Detect satellite internet"""
        is_satellite = False
        provider = None
        confidence = 0
        
        search_text = (isp or '').lower() + ' ' + (hostname or '').lower()
        
        # Check against known satellite providers
        for provider_name, patterns in self.satellite_providers.items():
            if any(pattern in search_text for pattern in patterns):
                is_satellite = True
                provider = provider_name
                confidence = 90
                break
        
        # Check for generic satellite indicators
        if not is_satellite:
            satellite_keywords = ['satellite', 'sat', 'orbital', 'space']
            if any(keyword in search_text for keyword in satellite_keywords):
                is_satellite = True
                confidence = 70
        
        return {
            'is_satellite': is_satellite,
            'provider': provider,
            'connection_type': 'satellite' if is_satellite else 'terrestrial',
            'latency_estimate': 'high (500-700ms)' if is_satellite else 'normal',
            'confidence': confidence,
            'timestamp': datetime.utcnow().isoformat() + 'Z'
        }
    
    def detect_iot(self, hostname: str = None, asn: str = None) -> Dict[str, Any]:
        """Detect IoT devices"""
        is_iot = False
        device_type = None
        confidence = 0
        
        search_text = (hostname or '').lower() + ' ' + (asn or '').lower()
        
        # Check against IoT patterns
        for category, patterns in self.iot_patterns.items():
            if any(pattern in search_text for pattern in patterns):
                is_iot = True
                device_type = category
                confidence = 75
                break
        
        # Generic IoT indicators
        if not is_iot:
            iot_keywords = ['iot', 'device', 'sensor', 'gateway']
            if any(keyword in search_text for keyword in iot_keywords):
                is_iot = True
                device_type = 'generic'
                confidence = 60
        
        return {
            'is_iot': is_iot,
            'device_type': device_type,
            'category': device_type.replace('_', ' ').title() if device_type else None,
            'security_risk': 'high' if is_iot else 'normal',
            'confidence': confidence,
            'timestamp': datetime.utcnow().isoformat() + 'Z'
        }
    
    def detect_residential_proxy(self, isp: str, asn: str, connection_type: str = None) -> Dict[str, Any]:
        """Advanced residential proxy detection"""
        is_residential_proxy = False
        confidence = 0
        indicators = []
        
        # Known residential proxy providers
        residential_proxy_providers = [
            'luminati', 'brightdata', 'oxylabs', 'smartproxy', 'geosurf',
            'netnut', 'proxy-seller', 'proxyrack', 'soax', 'proxy-cheap'
        ]
        
        search_text = (isp or '').lower() + ' ' + (asn or '').lower()
        
        # Check for residential proxy providers
        for provider in residential_proxy_providers:
            if provider in search_text:
                is_residential_proxy = True
                confidence = 90
                indicators.append(f'Known provider: {provider}')
                break
        
        # Pattern-based detection
        if not is_residential_proxy:
            # Residential ISP but datacenter behavior
            residential_keywords = ['telecom', 'broadband', 'cable', 'dsl', 'fiber']
            datacenter_keywords = ['hosting', 'server', 'cloud', 'vps']
            
            is_residential_isp = any(keyword in search_text for keyword in residential_keywords)
            has_datacenter_pattern = any(keyword in search_text for keyword in datacenter_keywords)
            
            if is_residential_isp and has_datacenter_pattern:
                is_residential_proxy = True
                confidence = 65
                indicators.append('Residential ISP with datacenter patterns')
        
        return {
            'is_residential_proxy': is_residential_proxy,
            'proxy_type': 'residential' if is_residential_proxy else 'none',
            'detection_indicators': indicators,
            'confidence': confidence,
            'risk_level': 'high' if is_residential_proxy else 'low',
            'timestamp': datetime.utcnow().isoformat() + 'Z'
        }

# Global instance
advanced_detector = AdvancedDetector()
