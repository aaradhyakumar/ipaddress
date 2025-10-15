#!/usr/bin/env python3
"""
GEOLOCATION ACCURACY SCORING MODULE
Calculates accuracy radius and confidence scores for IP geolocation data
"""

from typing import Dict, Any
import logging

logger = logging.getLogger(__name__)

class AccuracyScorer:
    """Calculate accuracy radius and confidence scores for geolocation data"""
    
    def __init__(self):
        # Accuracy radiuses by IP type (in kilometers)
        self.accuracy_by_type = {
            'datacenter': 50,      # Data centers have fixed locations
            'hosting': 50,
            'business': 100,       # Business IPs are fairly accurate
            'mobile': 500,         # Mobile IPs can roam
            'cellular': 500,
            'residential': 150,    # Residential is moderate
            'satellite': 1000,     # Satellite IPs are very broad
            'vpn': 5000,          # VPNs can be anywhere
            'proxy': 5000,
            'tor': 10000,         # Tor is extremely inaccurate
            'unknown': 200
        }
    
    def calculate_accuracy(self, geo_data: Dict[str, Any], threat_data: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Calculate geolocation accuracy radius and confidence score
        
        Args:
            geo_data: Geographic data from IP lookup
            threat_data: Optional threat intelligence data
            
        Returns:
            Dictionary with accuracy_radius_km, accuracy_radius_miles, confidence_score, and precision_level
        """
        
        # Start with base accuracy
        base_radius = 200  # km
        confidence = 75    # %
        
        # Factor 1: IP Type
        connection_type = str(geo_data.get('connection_type', 'unknown')).lower()
        isp = str(geo_data.get('isp', '')).lower()
        
        # Check if hosting/datacenter
        if any(word in isp for word in ['hosting', 'server', 'cloud', 'datacenter', 'amazon', 'google cloud', 'azure', 'digitalocean']):
            base_radius = self.accuracy_by_type['datacenter']
            confidence = 90
        # Check if VPN
        elif threat_data and (threat_data.get('is_vpn') or threat_data.get('is_tor') or threat_data.get('is_icloud_relay')):
            if threat_data.get('is_tor'):
                base_radius = self.accuracy_by_type['tor']
                confidence = 10
            elif threat_data.get('is_icloud_relay'):
                base_radius = self.accuracy_by_type['vpn']
                confidence = 15
            else:
                base_radius = self.accuracy_by_type['vpn']
                confidence = 20
        # Check if mobile
        elif 'mobile' in connection_type or 'cellular' in isp:
            base_radius = self.accuracy_by_type['mobile']
            confidence = 60
        # Check if business
        elif 'business' in connection_type or 'corporate' in isp:
            base_radius = self.accuracy_by_type['business']
            confidence = 80
        # Otherwise residential
        else:
            base_radius = self.accuracy_by_type['residential']
            confidence = 75
        
        # Factor 2: Geographic precision
        has_city = bool(geo_data.get('city'))
        has_coordinates = bool(geo_data.get('latitude')) and bool(geo_data.get('longitude'))
        has_postal_code = bool(geo_data.get('postal_code'))
        
        if has_city and has_coordinates and has_postal_code:
            # Very precise data
            confidence = min(100, confidence + 10)
            base_radius = max(10, base_radius - 50)
        elif has_city and has_coordinates:
            # Good precision
            confidence = min(100, confidence + 5)
            base_radius = max(20, base_radius - 25)
        elif has_city:
            # Moderate precision
            confidence = min(100, confidence)
        else:
            # Low precision - only country
            confidence = max(10, confidence - 20)
            base_radius = min(1000, base_radius + 100)
        
        # Factor 3: Data quality indicators
        if geo_data.get('asn'):
            confidence = min(100, confidence + 3)
        
        if geo_data.get('timezone'):
            confidence = min(100, confidence + 2)
        
        # Determine precision level
        if base_radius <= 50:
            precision_level = "Very High"
        elif base_radius <= 150:
            precision_level = "High"
        elif base_radius <= 500:
            precision_level = "Medium"
        elif base_radius <= 1000:
            precision_level = "Low"
        else:
            precision_level = "Very Low"
        
        return {
            'accuracy_radius_km': base_radius,
            'accuracy_radius_miles': round(base_radius * 0.621371, 1),
            'confidence_score': confidence,
            'precision_level': precision_level,
            'data_quality': 'high' if confidence >= 80 else 'medium' if confidence >= 60 else 'low',
            'method': 'multi_factor_analysis'
        }

# Global instance
accuracy_scorer = AccuracyScorer()
