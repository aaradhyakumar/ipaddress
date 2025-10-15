#!/usr/bin/env python3
"""
GDPR COMPLIANCE MODULE
Provides GDPR and privacy compliance indicators for IP geolocation
"""

from typing import Dict, Any

class GDPRCompliance:
    """Calculate GDPR compliance and privacy indicators"""
    
    def __init__(self):
        # EU/EEA countries subject to GDPR
        self.gdpr_countries = {
            'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR',
            'DE', 'GR', 'HU', 'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL',
            'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE', 'IS', 'LI', 'NO', 'GB'
        }
        
        # Privacy-focused countries
        self.high_privacy_countries = {
            'CH', 'NO', 'IS', 'CA', 'NZ', 'AU'  # Switzerland, Norway, Iceland, Canada, New Zealand, Australia
        }
        
        # Countries with strong data protection laws
        self.data_protection_laws = {
            'US': 'CCPA (California), State Privacy Laws',
            'CA': 'PIPEDA',
            'BR': 'LGPD',
            'JP': 'APPI',
            'KR': 'PIPA',
            'IN': 'IT Act, DPDP Bill',
            'ZA': 'POPIA',
            'SG': 'PDPA',
            'AU': 'Privacy Act',
            'NZ': 'Privacy Act',
            'CH': 'FADP'
        }
    
    def get_compliance_info(self, country_code: str) -> Dict[str, Any]:
        """
        Get GDPR and privacy compliance information
        
        Args:
            country_code: ISO 2-letter country code
            
        Returns:
            Dictionary with compliance indicators
        """
        
        is_eu = country_code in self.gdpr_countries
        is_gdpr = is_eu
        
        # Calculate privacy level
        if country_code in self.gdpr_countries:
            privacy_level = 'very_high'
        elif country_code in self.high_privacy_countries:
            privacy_level = 'high'
        elif country_code in self.data_protection_laws:
            privacy_level = 'medium'
        else:
            privacy_level = 'low'
        
        # Get applicable laws
        applicable_laws = []
        if is_gdpr:
            applicable_laws.append('GDPR')
        if country_code in self.data_protection_laws:
            applicable_laws.append(self.data_protection_laws[country_code])
        
        return {
            'is_eu_country': is_eu,
            'is_gdpr_compliant': is_gdpr,
            'privacy_level': privacy_level,
            'data_protection_laws': applicable_laws if applicable_laws else ['No specific regulations'],
            'requires_consent': is_gdpr or country_code in ['CA', 'BR', 'AU'],
            'allows_data_transfer': country_code not in ['CN', 'RU', 'IR'],
            'privacy_shield': country_code in self.gdpr_countries or country_code in ['US', 'CH']
        }

# Global instance
gdpr_compliance = GDPRCompliance()
