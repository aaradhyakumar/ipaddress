#!/usr/bin/env python3
"""
GEOGRAPHIC ENRICHMENT MODULE
Provides continent data, capital cities, flags, and other geographic metadata
"""

from typing import Dict, Any, Optional

class GeographicEnrichment:
    """Enrich geographic data with continent, capital, flags, and more"""
    
    def __init__(self):
        # Continent mapping
        self.continents = {
            # Africa
            'DZ': {'continent': 'Africa', 'code': 'AF', 'capital': 'Algiers'},
            'EG': {'continent': 'Africa', 'code': 'AF', 'capital': 'Cairo'},
            'ET': {'continent': 'Africa', 'code': 'AF', 'capital': 'Addis Ababa'},
            'KE': {'continent': 'Africa', 'code': 'AF', 'capital': 'Nairobi'},
            'NG': {'continent': 'Africa', 'code': 'AF', 'capital': 'Abuja'},
            'ZA': {'continent': 'Africa', 'code': 'AF', 'capital': 'Pretoria'},
            'MA': {'continent': 'Africa', 'code': 'AF', 'capital': 'Rabat'},
            'TN': {'continent': 'Africa', 'code': 'AF', 'capital': 'Tunis'},
            'GH': {'continent': 'Africa', 'code': 'AF', 'capital': 'Accra'},
            
            # Asia
            'CN': {'continent': 'Asia', 'code': 'AS', 'capital': 'Beijing'},
            'IN': {'continent': 'Asia', 'code': 'AS', 'capital': 'New Delhi'},
            'JP': {'continent': 'Asia', 'code': 'AS', 'capital': 'Tokyo'},
            'KR': {'continent': 'Asia', 'code': 'AS', 'capital': 'Seoul'},
            'SG': {'continent': 'Asia', 'code': 'AS', 'capital': 'Singapore'},
            'TH': {'continent': 'Asia', 'code': 'AS', 'capital': 'Bangkok'},
            'VN': {'continent': 'Asia', 'code': 'AS', 'capital': 'Hanoi'},
            'ID': {'continent': 'Asia', 'code': 'AS', 'capital': 'Jakarta'},
            'MY': {'continent': 'Asia', 'code': 'AS', 'capital': 'Kuala Lumpur'},
            'PH': {'continent': 'Asia', 'code': 'AS', 'capital': 'Manila'},
            'PK': {'continent': 'Asia', 'code': 'AS', 'capital': 'Islamabad'},
            'BD': {'continent': 'Asia', 'code': 'AS', 'capital': 'Dhaka'},
            'TR': {'continent': 'Asia', 'code': 'AS', 'capital': 'Ankara'},
            'SA': {'continent': 'Asia', 'code': 'AS', 'capital': 'Riyadh'},
            'AE': {'continent': 'Asia', 'code': 'AS', 'capital': 'Abu Dhabi'},
            'IL': {'continent': 'Asia', 'code': 'AS', 'capital': 'Jerusalem'},
            'IQ': {'continent': 'Asia', 'code': 'AS', 'capital': 'Baghdad'},
            'IR': {'continent': 'Asia', 'code': 'AS', 'capital': 'Tehran'},
            'HK': {'continent': 'Asia', 'code': 'AS', 'capital': 'Hong Kong'},
            'TW': {'continent': 'Asia', 'code': 'AS', 'capital': 'Taipei'},
            
            # Europe
            'DE': {'continent': 'Europe', 'code': 'EU', 'capital': 'Berlin'},
            'GB': {'continent': 'Europe', 'code': 'EU', 'capital': 'London'},
            'FR': {'continent': 'Europe', 'code': 'EU', 'capital': 'Paris'},
            'IT': {'continent': 'Europe', 'code': 'EU', 'capital': 'Rome'},
            'ES': {'continent': 'Europe', 'code': 'EU', 'capital': 'Madrid'},
            'NL': {'continent': 'Europe', 'code': 'EU', 'capital': 'Amsterdam'},
            'SE': {'continent': 'Europe', 'code': 'EU', 'capital': 'Stockholm'},
            'NO': {'continent': 'Europe', 'code': 'EU', 'capital': 'Oslo'},
            'DK': {'continent': 'Europe', 'code': 'EU', 'capital': 'Copenhagen'},
            'FI': {'continent': 'Europe', 'code': 'EU', 'capital': 'Helsinki'},
            'PL': {'continent': 'Europe', 'code': 'EU', 'capital': 'Warsaw'},
            'RU': {'continent': 'Europe', 'code': 'EU', 'capital': 'Moscow'},
            'UA': {'continent': 'Europe', 'code': 'EU', 'capital': 'Kyiv'},
            'CH': {'continent': 'Europe', 'code': 'EU', 'capital': 'Bern'},
            'BE': {'continent': 'Europe', 'code': 'EU', 'capital': 'Brussels'},
            'AT': {'continent': 'Europe', 'code': 'EU', 'capital': 'Vienna'},
            'PT': {'continent': 'Europe', 'code': 'EU', 'capital': 'Lisbon'},
            'GR': {'continent': 'Europe', 'code': 'EU', 'capital': 'Athens'},
            'CZ': {'continent': 'Europe', 'code': 'EU', 'capital': 'Prague'},
            'IE': {'continent': 'Europe', 'code': 'EU', 'capital': 'Dublin'},
            
            # North America
            'US': {'continent': 'North America', 'code': 'NA', 'capital': 'Washington, D.C.'},
            'CA': {'continent': 'North America', 'code': 'NA', 'capital': 'Ottawa'},
            'MX': {'continent': 'North America', 'code': 'NA', 'capital': 'Mexico City'},
            
            # South America
            'BR': {'continent': 'South America', 'code': 'SA', 'capital': 'Brasília'},
            'AR': {'continent': 'South America', 'code': 'SA', 'capital': 'Buenos Aires'},
            'CL': {'continent': 'South America', 'code': 'SA', 'capital': 'Santiago'},
            'CO': {'continent': 'South America', 'code': 'SA', 'capital': 'Bogotá'},
            'PE': {'continent': 'South America', 'code': 'SA', 'capital': 'Lima'},
            'VE': {'continent': 'South America', 'code': 'SA', 'capital': 'Caracas'},
            
            # Oceania
            'AU': {'continent': 'Oceania', 'code': 'OC', 'capital': 'Canberra'},
            'NZ': {'continent': 'Oceania', 'code': 'OC', 'capital': 'Wellington'},
        }
        
        # Country flag emojis
        self.flag_emojis = {
            'US': '🇺🇸', 'GB': '🇬🇧', 'DE': '🇩🇪', 'FR': '🇫🇷', 'JP': '🇯🇵',
            'CN': '🇨🇳', 'IN': '🇮🇳', 'BR': '🇧🇷', 'CA': '🇨🇦', 'AU': '🇦🇺',
            'KR': '🇰🇷', 'IT': '🇮🇹', 'ES': '🇪🇸', 'MX': '🇲🇽', 'ID': '🇮🇩',
            'NL': '🇳🇱', 'SA': '🇸🇦', 'CH': '🇨🇭', 'SE': '🇸🇪', 'PL': '🇵🇱',
            'RU': '🇷🇺', 'SG': '🇸🇬', 'NO': '🇳🇴', 'DK': '🇩🇰', 'FI': '🇫🇮',
            'BE': '🇧🇪', 'AT': '🇦🇹', 'IL': '🇮🇱', 'AE': '🇦🇪', 'PH': '🇵🇭',
            'MY': '🇲🇾', 'TH': '🇹🇭', 'ZA': '🇿🇦', 'AR': '🇦🇷', 'CO': '🇨🇴',
            'CL': '🇨🇱', 'PT': '🇵🇹', 'CZ': '🇨🇿', 'GR': '🇬🇷', 'IE': '🇮🇪',
            'NZ': '🇳🇿', 'VN': '🇻🇳', 'EG': '🇪🇬', 'NG': '🇳🇬', 'PK': '🇵🇰',
            'BD': '🇧🇩', 'UA': '🇺🇦', 'VE': '🇻🇪', 'PE': '🇵🇪', 'HK': '🇭🇰',
            'TW': '🇹🇼', 'TR': '🇹🇷', 'IQ': '🇮🇶', 'IR': '🇮🇷', 'KE': '🇰🇪',
            'MA': '🇲🇦', 'DZ': '🇩🇿', 'TN': '🇹🇳', 'GH': '🇬🇭', 'ET': '🇪🇹'
        }
    
    def enrich(self, country_code: str) -> Dict[str, Any]:
        """
        Enrich geographic data with continent, capital, and flags
        
        Args:
            country_code: ISO 2-letter country code
            
        Returns:
            Dictionary with enriched geographic data
        """
        
        # Get continent info
        continent_info = self.continents.get(country_code, {
            'continent': 'Unknown',
            'code': 'XX',
            'capital': 'Unknown'
        })
        
        # Get flag emoji
        flag_emoji = self.flag_emojis.get(country_code, '🏳️')
        flag_url = f"https://flagcdn.com/w320/{country_code.lower()}.png"
        
        return {
            'continent_name': continent_info['continent'],
            'continent_code': continent_info['code'],
            'capital_city': continent_info['capital'],
            'country_flag_emoji': flag_emoji,
            'country_flag_url': flag_url
        }

# Global instance
geographic_enrichment = GeographicEnrichment()
