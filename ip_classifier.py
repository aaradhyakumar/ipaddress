"""
IP Address Classifier - Handles all types of IP addresses
Supports IPv4, IPv6, reserved, private, public, and special-purpose IPs
"""
import ipaddress
import logging

logger = logging.getLogger(__name__)

class IPClassifier:
    """Comprehensive IP address classification and validation"""
    
    # Reserved IP ranges for documentation (RFC 5737)
    DOCUMENTATION_RANGES = [
        ipaddress.IPv4Network('192.0.2.0/24'),      # TEST-NET-1
        ipaddress.IPv4Network('198.51.100.0/24'),   # TEST-NET-2
        ipaddress.IPv4Network('203.0.113.0/24'),    # TEST-NET-3
    ]
    
    # Private IP ranges (RFC 1918)
    PRIVATE_RANGES = [
        ipaddress.IPv4Network('10.0.0.0/8'),
        ipaddress.IPv4Network('172.16.0.0/12'),
        ipaddress.IPv4Network('192.168.0.0/16'),
    ]
    
    # Special purpose ranges
    SPECIAL_RANGES = {
        'loopback': [ipaddress.IPv4Network('127.0.0.0/8')],
        'link_local': [ipaddress.IPv4Network('169.254.0.0/16')],
        'multicast': [ipaddress.IPv4Network('224.0.0.0/4')],
        'reserved': [ipaddress.IPv4Network('240.0.0.0/4')],
        'broadcast': ['255.255.255.255'],
        'this_network': [ipaddress.IPv4Network('0.0.0.0/8')],
    }
    
    @staticmethod
    def validate_and_classify(ip_str):
        """
        Validate and classify an IP address
        Returns: dict with classification info
        """
        try:
            # Parse IP address
            ip_obj = ipaddress.ip_address(ip_str)
            
            classification = {
                'valid': True,
                'ip': str(ip_obj),
                'version': ip_obj.version,
                'is_ipv4': ip_obj.version == 4,
                'is_ipv6': ip_obj.version == 6,
                'type': None,
                'can_geolocate': True,
                'message': None,
                'special_purpose': None
            }
            
            # IPv4 classification
            if ip_obj.version == 4:
                classification.update(IPClassifier._classify_ipv4(ip_obj))
            
            # IPv6 classification
            elif ip_obj.version == 6:
                classification.update(IPClassifier._classify_ipv6(ip_obj))
            
            return classification
            
        except ValueError as e:
            return {
                'valid': False,
                'ip': ip_str,
                'error': f'Invalid IP address: {str(e)}',
                'can_geolocate': False
            }
    
    @staticmethod
    def _classify_ipv4(ip_obj):
        """Classify IPv4 address"""
        
        # Documentation/Testing IPs
        for net in IPClassifier.DOCUMENTATION_RANGES:
            if ip_obj in net:
                return {
                    'type': 'documentation',
                    'can_geolocate': False,
                    'message': 'Reserved for documentation/testing (RFC 5737)',
                    'special_purpose': 'TEST-NET',
                    'network_range': str(net)
                }
        
        # Private IPs
        for net in IPClassifier.PRIVATE_RANGES:
            if ip_obj in net:
                return {
                    'type': 'private',
                    'can_geolocate': False,
                    'message': 'Private network IP address (RFC 1918)',
                    'special_purpose': 'Private Network',
                    'network_range': str(net)
                }
        
        # Loopback
        for net in IPClassifier.SPECIAL_RANGES['loopback']:
            if ip_obj in net:
                return {
                    'type': 'loopback',
                    'can_geolocate': False,
                    'message': 'Loopback address (localhost)',
                    'special_purpose': 'Loopback',
                    'network_range': '127.0.0.0/8'
                }
        
        # Link-local
        for net in IPClassifier.SPECIAL_RANGES['link_local']:
            if ip_obj in net:
                return {
                    'type': 'link_local',
                    'can_geolocate': False,
                    'message': 'Link-local address (APIPA)',
                    'special_purpose': 'Link-Local',
                    'network_range': '169.254.0.0/16'
                }
        
        # Multicast
        for net in IPClassifier.SPECIAL_RANGES['multicast']:
            if ip_obj in net:
                return {
                    'type': 'multicast',
                    'can_geolocate': False,
                    'message': 'Multicast address',
                    'special_purpose': 'Multicast',
                    'network_range': '224.0.0.0/4'
                }
        
        # Reserved
        for net in IPClassifier.SPECIAL_RANGES['reserved']:
            if ip_obj in net:
                return {
                    'type': 'reserved',
                    'can_geolocate': False,
                    'message': 'Reserved for future use',
                    'special_purpose': 'Reserved',
                    'network_range': '240.0.0.0/4'
                }
        
        # Broadcast
        if str(ip_obj) == '255.255.255.255':
            return {
                'type': 'broadcast',
                'can_geolocate': False,
                'message': 'Broadcast address',
                'special_purpose': 'Broadcast'
            }
        
        # This network
        for net in IPClassifier.SPECIAL_RANGES['this_network']:
            if ip_obj in net:
                return {
                    'type': 'this_network',
                    'can_geolocate': False,
                    'message': 'This network address',
                    'special_purpose': 'This Network',
                    'network_range': '0.0.0.0/8'
                }
        
        # Public IP (can be geolocated)
        return {
            'type': 'public',
            'can_geolocate': True,
            'message': 'Public IP address',
            'special_purpose': None
        }
    
    @staticmethod
    def _classify_ipv6(ip_obj):
        """Classify IPv6 address"""
        
        # Loopback
        if ip_obj.is_loopback:
            return {
                'type': 'loopback',
                'can_geolocate': False,
                'message': 'IPv6 loopback address (::1)',
                'special_purpose': 'Loopback'
            }
        
        # Link-local
        if ip_obj.is_link_local:
            return {
                'type': 'link_local',
                'can_geolocate': False,
                'message': 'IPv6 link-local address',
                'special_purpose': 'Link-Local',
                'network_range': 'fe80::/10'
            }
        
        # Private/Unique Local
        if ip_obj.is_private:
            return {
                'type': 'private',
                'can_geolocate': False,
                'message': 'IPv6 unique local address',
                'special_purpose': 'Private/ULA',
                'network_range': 'fc00::/7'
            }
        
        # Multicast
        if ip_obj.is_multicast:
            return {
                'type': 'multicast',
                'can_geolocate': False,
                'message': 'IPv6 multicast address',
                'special_purpose': 'Multicast',
                'network_range': 'ff00::/8'
            }
        
        # Reserved
        if ip_obj.is_reserved:
            return {
                'type': 'reserved',
                'can_geolocate': False,
                'message': 'IPv6 reserved address',
                'special_purpose': 'Reserved'
            }
        
        # Documentation (2001:db8::/32)
        if str(ip_obj).startswith('2001:db8:'):
            return {
                'type': 'documentation',
                'can_geolocate': False,
                'message': 'IPv6 documentation address (RFC 3849)',
                'special_purpose': 'Documentation',
                'network_range': '2001:db8::/32'
            }
        
        # Public IPv6 (can be geolocated)
        return {
            'type': 'public',
            'can_geolocate': True,
            'message': 'Public IPv6 address',
            'special_purpose': None
        }
    
    @staticmethod
    def get_special_response(ip_str, classification):
        """Generate appropriate response for special IP addresses"""
        
        if not classification.get('valid'):
            return {
                'error': True,
                'ip': ip_str,
                'message': classification.get('error', 'Invalid IP address'),
                'type': 'invalid',
                'can_geolocate': False
            }
        
        if not classification.get('can_geolocate'):
            response = {
                'ip': classification['ip'],
                'ip_version': f"IPv{classification['version']}",
                'type': classification.get('type'),
                'special_purpose': classification.get('special_purpose'),
                'message': classification.get('message'),
                'can_geolocate': False,
                'geolocation_available': False
            }
            
            # Add network range if available
            if classification.get('network_range'):
                response['network_range'] = classification['network_range']
            
            # Add helpful information based on type
            if classification['type'] == 'documentation':
                response['usage'] = 'Used in documentation and examples only. Never appears on the Internet.'
                response['rfc'] = 'RFC 5737 (IPv4) or RFC 3849 (IPv6)'
            
            elif classification['type'] == 'private':
                response['usage'] = 'Used within private networks. Not routable on the Internet.'
                response['rfc'] = 'RFC 1918 (IPv4) or RFC 4193 (IPv6)'
            
            elif classification['type'] == 'loopback':
                response['usage'] = 'Loopback address. Routes traffic to the local machine.'
                response['location'] = 'localhost (your computer)'
            
            elif classification['type'] == 'link_local':
                response['usage'] = 'Link-local address. Used for local network only.'
            
            return response
        
        # Public IP - can proceed with geolocation
        return None

# Create global instance
ip_classifier = IPClassifier()
