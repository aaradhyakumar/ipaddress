"""IP enhancement module - stub for compatibility"""

class IPEnhancer:
    def enhance(self, geo_data, ip):
        """Stub function - returns data unchanged"""
        return geo_data
    
    def enhance_ip_data(self, ip, geo_data, asn=''):
        """Stub function - returns enhancement dict"""
        return {
            'hostname': None,
            'anycast_info': None,
            'enhanced_geolocation': None,
            'accuracy_improved': False
        }

ip_enhancer = IPEnhancer()
