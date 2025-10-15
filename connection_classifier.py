#!/usr/bin/env python3
"""
CONNECTION TYPE CLASSIFIER
Unified classification of IP connection types
"""

from typing import Dict, Any

class ConnectionClassifier:
    """Classify IP connection types into unified categories"""
    
    def __init__(self):
        # Keywords for classification
        self.datacenter_keywords = [
            'hosting', 'server', 'cloud', 'datacenter', 'data center', 'amazon', 
            'google cloud', 'azure', 'digitalocean', 'vultr', 'linode', 'ovh', 
            'hetzner', 'aws', 'gcp', 'colocation', 'colo'
        ]
        
        self.mobile_keywords = [
            'mobile', 'cellular', 'wireless', 'lte', '4g', '5g', 'umts', 'gsm',
            'carrier', 'vodafone', 't-mobile', 'verizon', 'att', 'at&t', 'sprint',
            'orange', 'telefonica', 'airtel'
        ]
        
        self.business_keywords = [
            'business', 'corporate', 'enterprise', 'company', 'fiber', 'fibre',
            'dedicated', 'leased', 'metro', 'backbone'
        ]
        
        self.education_keywords = [
            'university', 'college', 'school', 'education', 'academic', 'edu',
            'research', 'institute', 'campus'
        ]
        
        self.residential_keywords = [
            'broadband', 'cable', 'dsl', 'adsl', 'vdsl', 'ftth', 'fttc', 'fios',
            'residential', 'home', 'consumer', 'comcast', 'cox', 'spectrum',
            'bt', 'sky', 'virgin'
        ]
    
    def classify(self, geo_data: Dict[str, Any], threat_data: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Classify connection type into unified categories
        
        Args:
            geo_data: Geographic data from IP lookup
            threat_data: Optional threat intelligence data
            
        Returns:
            Dictionary with connection_type and related metadata
        """
        
        isp = str(geo_data.get('isp', '')).lower()
        org = str(geo_data.get('organization', '')).lower()
        asn = str(geo_data.get('asn', '')).lower()
        
        search_text = f"{isp} {org} {asn}"
        
        # Priority classification
        
        # 1. Check threat data for proxies/VPNs
        if threat_data:
            if threat_data.get('is_tor'):
                return {
                    'connection_type': 'tor',
                    'connection_category': 'anonymizer',
                    'is_anonymous': True,
                    'is_residential': False,
                    'confidence': 95
                }
            elif threat_data.get('is_vpn'):
                return {
                    'connection_type': 'vpn',
                    'connection_category': 'anonymizer',
                    'is_anonymous': True,
                    'is_residential': False,
                    'confidence': 90
                }
            elif threat_data.get('is_icloud_relay'):
                return {
                    'connection_type': 'icloud_relay',
                    'connection_category': 'privacy_service',
                    'is_anonymous': True,
                    'is_residential': False,
                    'confidence': 90
                }
            elif threat_data.get('is_proxy'):
                return {
                    'connection_type': 'proxy',
                    'connection_category': 'anonymizer',
                    'is_anonymous': True,
                    'is_residential': False,
                    'confidence': 85
                }
        
        # 2. Check datacenter/hosting
        if any(keyword in search_text for keyword in self.datacenter_keywords):
            return {
                'connection_type': 'datacenter',
                'connection_category': 'hosting',
                'is_anonymous': False,
                'is_residential': False,
                'confidence': 90
            }
        
        # 3. Check education
        if any(keyword in search_text for keyword in self.education_keywords):
            return {
                'connection_type': 'education',
                'connection_category': 'institutional',
                'is_anonymous': False,
                'is_residential': False,
                'confidence': 85
            }
        
        # 4. Check mobile/cellular
        if any(keyword in search_text for keyword in self.mobile_keywords):
            return {
                'connection_type': 'mobile',
                'connection_category': 'cellular',
                'is_anonymous': False,
                'is_residential': True,
                'confidence': 85
            }
        
        # 5. Check business
        if any(keyword in search_text for keyword in self.business_keywords):
            return {
                'connection_type': 'business',
                'connection_category': 'commercial',
                'is_anonymous': False,
                'is_residential': False,
                'confidence': 75
            }
        
        # 6. Check residential
        if any(keyword in search_text for keyword in self.residential_keywords):
            return {
                'connection_type': 'residential',
                'connection_category': 'consumer',
                'is_anonymous': False,
                'is_residential': True,
                'confidence': 80
            }
        
        # Default: unknown (likely residential)
        return {
            'connection_type': 'unknown',
            'connection_category': 'unclassified',
            'is_anonymous': False,
            'is_residential': True,
            'confidence': 50
        }

# Global instance
connection_classifier = ConnectionClassifier()
