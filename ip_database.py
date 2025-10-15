import os
import json
import urllib.request
import gzip
import csv
import ipaddress
import logging
from typing import Dict, Optional, Any
from datetime import datetime

logger = logging.getLogger(__name__)

class IPDatabase:
    """IP geolocation database handler using free databases"""
    
    def __init__(self):
        self.db_file = 'data/ip_database.json'
        self.db_data = {}
        self.fallback_data = self._get_fallback_data()
    
    def _get_fallback_data(self) -> Dict[str, Any]:
        """Fallback data for common IPs and development"""
        return {
            '8.8.8.8': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'California',
                'region_code': 'CA',
                'city': 'Mountain View',
                'zip_code': '94043',
                'latitude': 37.4056,
                'longitude': -122.0775,
                'timezone': 'America/Los_Angeles',
                'currency': 'USD',
                'isp': 'Google LLC',
                'asn': 'AS15169',
                'confidence': 0.95
            },
            '1.1.1.1': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'California',
                'region_code': 'CA',
                'city': 'San Francisco',
                'zip_code': '94107',
                'latitude': 37.7621,
                'longitude': -122.3971,
                'timezone': 'America/Los_Angeles',
                'currency': 'USD',
                'isp': 'Cloudflare Inc',
                'asn': 'AS13335',
                'confidence': 0.95
            },
            '208.67.222.222': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'California',
                'region_code': 'CA',
                'city': 'San Jose',
                'zip_code': '95101',
                'latitude': 37.3382,
                'longitude': -121.8863,
                'timezone': 'America/Los_Angeles',
                'currency': 'USD',
                'isp': 'Cisco OpenDNS LLC',
                'asn': 'AS36692',
                'confidence': 0.95
            },
            '104.16.249.249': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'California',
                'region_code': 'CA',
                'city': 'San Francisco',
                'zip_code': '94107',
                'latitude': 37.7749,
                'longitude': -122.4194,
                'timezone': 'America/Los_Angeles',
                'currency': 'USD',
                'isp': 'Cloudflare Inc',
                'asn': 'AS13335',
                'confidence': 0.95
            },
            '157.240.241.35': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'California',
                'region_code': 'CA',
                'city': 'Menlo Park',
                'zip_code': '94025',
                'latitude': 37.4529,
                'longitude': -122.1817,
                'timezone': 'America/Los_Angeles',
                'currency': 'USD',
                'isp': 'Meta Platforms Inc',
                'asn': 'AS32934',
                'confidence': 0.95
            },
            '192.30.255.112': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'California',
                'region_code': 'CA',
                'city': 'San Francisco',
                'zip_code': '94107',
                'latitude': 37.7749,
                'longitude': -122.4194,
                'timezone': 'America/Los_Angeles',
                'currency': 'USD',
                'isp': 'GitHub Inc',
                'asn': 'AS36459',
                'confidence': 0.95
            },
            '151.101.193.140': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'California', 
                'region_code': 'CA',
                'city': 'San Francisco',
                'zip_code': '94107',
                'latitude': 37.7749,
                'longitude': -122.4194,
                'timezone': 'America/Los_Angeles',
                'currency': 'USD',
                'isp': 'Fastly Inc',
                'asn': 'AS54113',
                'confidence': 0.95
            },
            '128.14.132.134': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'Pennsylvania',
                'region_code': 'PA',
                'city': 'Pittsburgh',
                'zip_code': '15213',
                'latitude': 40.4406,
                'longitude': -79.9959,
                'timezone': 'America/New_York',
                'currency': 'USD',
                'isp': 'Carnegie Mellon University',
                'asn': 'AS9',
                'confidence': 0.95
            },
            '198.41.0.4': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'Virginia',
                'region_code': 'VA',
                'city': 'Herndon',
                'zip_code': '20170',
                'latitude': 38.9517,
                'longitude': -77.3831,
                'timezone': 'America/New_York',
                'currency': 'USD',
                'isp': 'VeriSign Global Registry Services',
                'asn': 'AS26415',
                'confidence': 0.95
            },
            '199.7.91.13': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'Virginia',
                'region_code': 'VA',
                'city': 'Herndon',
                'zip_code': '20170',
                'latitude': 38.9517,
                'longitude': -77.3831,
                'timezone': 'America/New_York',
                'currency': 'USD',
                'isp': 'VeriSign Global Registry Services',
                'asn': 'AS26415',
                'confidence': 0.95
            },
            # IPv6 addresses
            '2001:4860:4860::8888': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'California',
                'region_code': 'CA',
                'city': 'Mountain View',
                'zip_code': '94043',
                'latitude': 37.4056,
                'longitude': -122.0775,
                'timezone': 'America/Los_Angeles',
                'currency': 'USD',
                'isp': 'Google LLC',
                'asn': 'AS15169',
                'confidence': 0.95
            },
            '2001:4860:4860::8844': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'California',
                'region_code': 'CA',
                'city': 'Mountain View',
                'zip_code': '94043',
                'latitude': 37.4056,
                'longitude': -122.0775,
                'timezone': 'America/Los_Angeles',
                'currency': 'USD',
                'isp': 'Google LLC',
                'asn': 'AS15169',
                'confidence': 0.95
            },
            '2606:4700:4700::1111': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'California',
                'region_code': 'CA',
                'city': 'San Francisco',
                'zip_code': '94107',
                'latitude': 37.7621,
                'longitude': -122.3971,
                'timezone': 'America/Los_Angeles',
                'currency': 'USD',
                'isp': 'Cloudflare Inc',
                'asn': 'AS13335',
                'confidence': 0.95
            },
            '2606:4700:4700::1001': {
                'country': 'United States',
                'country_code': 'US',
                'region': 'California',
                'region_code': 'CA',
                'city': 'San Francisco',
                'zip_code': '94107',
                'latitude': 37.7621,
                'longitude': -122.3971,
                'timezone': 'America/Los_Angeles',
                'currency': 'USD',
                'isp': 'Cloudflare Inc',
                'asn': 'AS13335',
                'confidence': 0.95
            }
        }
    
    def initialize(self):
        """Initialize the IP database"""
        try:
            # Try to load existing database
            if os.path.exists(self.db_file):
                with open(self.db_file, 'r') as f:
                    self.db_data = json.load(f)
                logger.info(f"Loaded IP database with {len(self.db_data)} entries")
            else:
                # Create basic database structure
                self.db_data = {}
                self._save_database()
                logger.info("Created new IP database")
                
        except Exception as e:
            logger.error(f"Error initializing IP database: {str(e)}")
            self.db_data = {}
    
    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        """Lookup IP geolocation data with real-time external API - ALWAYS fetch fresh data for accuracy"""
        try:
            # PRIORITY 1: Try external API lookup for REAL-TIME accurate data
            external_data = self._fetch_from_external_api(ip)
            if external_data:
                from datetime import datetime
                external_data['cached_at'] = datetime.utcnow().isoformat() + 'Z'
                external_data['data_source'] = 'real-time_api'
                # Cache external data
                self.db_data[ip] = external_data
                self._save_database_async()
                logger.info(f"✅ Using REAL-TIME data for {ip}: {external_data.get('city')}, {external_data.get('country')}")
                return external_data
            
            # PRIORITY 2: Check if IP is in our database (cached data from previous API calls)
            if ip in self.db_data:
                cached_data = self.db_data[ip]
                # Check if cached data is recent (less than 1 day old for accuracy)
                if 'cached_at' in cached_data:
                    from datetime import datetime, timedelta
                    cached_at = datetime.fromisoformat(cached_data['cached_at'].replace('Z', '+00:00'))
                    if datetime.now().replace(tzinfo=cached_at.tzinfo) - cached_at < timedelta(hours=24):
                        logger.info(f"📦 Using cached data for {ip} (less than 24h old)")
                        return cached_data
            
            # PRIORITY 3: Check fallback data for known IPs (ONLY if API failed)
            if ip in self.fallback_data:
                result = self.fallback_data[ip].copy()
                from datetime import datetime
                result['cached_at'] = datetime.utcnow().isoformat() + 'Z'
                result['data_source'] = 'fallback_data'
                logger.warning(f"⚠️ Using FALLBACK data for {ip} (API failed, may be outdated)")
                # Cache the result
                self.db_data[ip] = result
                self._save_database_async()
                return result
            
            # PRIORITY 4: For unknown IPs, return estimated data based on IP ranges
            estimated_data = self._estimate_location(ip)
            if estimated_data:
                from datetime import datetime
                estimated_data['cached_at'] = datetime.utcnow().isoformat() + 'Z'
                estimated_data['data_source'] = 'estimated'
                logger.warning(f"⚠️ Using ESTIMATED data for {ip}")
                # Cache estimated data
                self.db_data[ip] = estimated_data
                self._save_database_async()
                return estimated_data
            
            return None
            
        except Exception as e:
            logger.error(f"Error looking up IP {ip}: {str(e)}")
            return None
    
    def _estimate_location(self, ip: str) -> Optional[Dict[str, Any]]:
        """Estimate location based on IP address ranges"""
        try:
            ip_obj = ipaddress.ip_address(ip)
            
            # Basic geographic estimation based on IP ranges
            # This is a simplified approach - in production, use a proper GeoIP database
            
            if ip_obj.is_private:
                return {
                    'country': 'Private Network',
                    'country_code': 'XX',
                    'region': 'Private',
                    'region_code': 'XX',
                    'city': 'Private Network',
                    'zip_code': 'Unknown',
                    'latitude': 0.0,
                    'longitude': 0.0,
                    'timezone': 'UTC',
                    'currency': 'USD',
                    'isp': 'Private Network',
                    'asn': 'Unknown',
                    'confidence': 0.1
                }
            
            # Rough estimation based on first octet for IPv4
            if isinstance(ip_obj, ipaddress.IPv4Address):
                first_octet = int(str(ip_obj).split('.')[0])
                return self._estimate_by_first_octet(first_octet)
            else:
                # IPv6 - enhanced estimation based on known prefixes
                return self._estimate_ipv6_location(ip_obj)
                
        except Exception as e:
            logger.error(f"Error estimating location for {ip}: {str(e)}")
            return None
    
    def _fetch_from_external_api(self, ip: str) -> Optional[Dict[str, Any]]:
        """Fetch geolocation data from external API with multiple fallbacks for reliability"""
        import urllib.request
        import json
        
        # Try multiple APIs in order of reliability
        apis = [
            {
                'name': 'ip-api.com',
                'url': f'http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,query',
                'parser': self._parse_ipapi_response
            },
            {
                'name': 'ipapi.co',
                'url': f'https://ipapi.co/{ip}/json/',
                'parser': self._parse_ipapico_response
            }
        ]
        
        for api in apis:
            try:
                with urllib.request.urlopen(api['url'], timeout=5) as response:
                    data = json.loads(response.read().decode())
                    
                    # Parse response using appropriate parser
                    result = api['parser'](data, ip)
                    if result:
                        logger.info(f"✅ Fetched ACCURATE data from {api['name']} for {ip}: {result['city']}, {result['country']}")
                        return result
                        
            except Exception as e:
                logger.warning(f"⚠️ {api['name']} failed for {ip}: {str(e)}")
                continue
        
        logger.error(f"❌ All external APIs failed for {ip}")
        return None
    
    def _parse_ipapi_response(self, data: Dict, ip: str) -> Optional[Dict[str, Any]]:
        """Parse ip-api.com response"""
        try:
            if data.get('status') != 'success':
                return None
            
            return {
                'country': data.get('country', 'Unknown'),
                'country_code': data.get('countryCode', 'XX'),
                'region': data.get('regionName', 'Unknown'),
                'region_code': data.get('region', ''),
                'city': data.get('city', 'Unknown'),
                'zip_code': data.get('zip', ''),
                'latitude': float(data.get('lat', 0.0)),
                'longitude': float(data.get('lon', 0.0)),
                'timezone': data.get('timezone', 'UTC'),
                'currency': 'USD',  # Will be fixed by accuracy enhancements
                'isp': data.get('isp', 'Unknown ISP'),
                'org': data.get('org', data.get('isp', 'Unknown')),
                'asn': data.get('as', '').split()[0] if data.get('as') else 'Unknown',
                'confidence': 0.95,  # ip-api.com is very accurate
                'api_source': 'ip-api.com'
            }
        except Exception as e:
            logger.error(f"Error parsing ip-api.com response: {e}")
            return None
    
    def _parse_ipapico_response(self, data: Dict, ip: str) -> Optional[Dict[str, Any]]:
        """Parse ipapi.co response"""
        try:
            if 'error' in data:
                return None
            
            return {
                'country': data.get('country_name', 'Unknown'),
                'country_code': data.get('country_code', 'XX'),
                'region': data.get('region', 'Unknown'),
                'region_code': data.get('region_code', 'XX'),
                'city': data.get('city', 'Unknown'),
                'zip_code': data.get('postal', ''),
                'latitude': float(data.get('latitude', 0.0)),
                'longitude': float(data.get('longitude', 0.0)),
                'timezone': data.get('timezone', 'UTC'),
                'currency': data.get('currency', 'USD'),
                'isp': data.get('org', 'Unknown ISP'),
                'org': data.get('org', 'Unknown'),
                'asn': data.get('asn', 'Unknown'),
                'confidence': 0.9,
                'api_source': 'ipapi.co'
            }
        except Exception as e:
            logger.error(f"Error parsing ipapi.co response: {e}")
            return None
    
    def _get_zip_code_fallback(self, data: Dict[str, Any]) -> str:
        """Get zip code with intelligent fallback when API returns null"""
        postal = data.get('postal')
        if postal and postal.strip():
            return postal
        
        # Fallback based on city and country for major cities
        city = data.get('city', '').lower() if data.get('city') else ''
        country_code = data.get('country_code', '')
        region = data.get('region', '').lower() if data.get('region') else ''
        
        # Indian cities zip code mapping (comprehensive)
        if country_code == 'IN':
            indian_cities = {
                # Major cities
                'ongole': '523001', 'mumbai': '400001', 'bangalore': '560001', 
                'bengaluru': '560001', 'delhi': '110001', 'new delhi': '110001',
                'chennai': '600001', 'kolkata': '700001', 'hyderabad': '500001',
                'pune': '411001', 'ahmedabad': '380001', 'surat': '395001',
                'jaipur': '302001', 'lucknow': '226001', 'kanpur': '208001',
                'nagpur': '440001', 'visakhapatnam': '530001', 'bhopal': '462001',
                'patna': '800001', 'vadodara': '390001', 'indore': '452001',
                'thane': '400601', 'agra': '282001', 'kochi': '682001',
                'gurgaon': '122001', 'gurugram': '122001', 'noida': '201301',
                'coimbatore': '641001', 'madurai': '625001', 'rajkot': '360001'
            }
            fallback = indian_cities.get(city)
            if fallback:
                return fallback
            
            # Region-based fallback for India
            if 'andhra pradesh' in region:
                return '520001'
            elif 'karnataka' in region:
                return '560001'
            elif 'maharashtra' in region:
                return '400001'
            elif 'tamil nadu' in region:
                return '600001'
        
        # US cities (comprehensive)
        elif country_code == 'US':
            us_cities = {
                'new york': '10001', 'los angeles': '90001', 'chicago': '60601',
                'houston': '77001', 'phoenix': '85001', 'philadelphia': '19101',
                'san antonio': '78201', 'san diego': '92101', 'dallas': '75201',
                'san jose': '95101', 'austin': '78701', 'jacksonville': '32099',
                'san francisco': '94102', 'columbus': '43085', 'charlotte': '28202',
                'fort worth': '76102', 'detroit': '48226', 'el paso': '79901',
                'memphis': '38103', 'seattle': '98101', 'denver': '80202',
                'washington': '20001', 'boston': '02108', 'nashville': '37201',
                'baltimore': '21201', 'oklahoma city': '73102', 'louisville': '40202',
                'portland': '97201', 'las vegas': '89101', 'milwaukee': '53202',
                'albuquerque': '87101', 'tucson': '85701', 'fresno': '93650',
                'sacramento': '95814', 'mesa': '85201', 'kansas city': '64108',
                'atlanta': '30301', 'omaha': '68102', 'colorado springs': '80903',
                'raleigh': '27601', 'miami': '33101', 'virginia beach': '23450',
                'oakland': '94612', 'minneapolis': '55401', 'tulsa': '74103',
                'arlington': '76010', 'tampa': '33602', 'new orleans': '70112'
            }
            fallback = us_cities.get(city)
            if fallback:
                return fallback
        
        # European cities
        elif country_code in ['DE', 'FR', 'UK', 'GB', 'IT', 'ES', 'NL', 'BE', 'AT', 'CH']:
            european_cities = {
                # Germany
                'berlin': '10115', 'munich': '80331', 'hamburg': '20095',
                'cologne': '50667', 'frankfurt am main': '60311', 'stuttgart': '70173',
                'düsseldorf': '40213', 'dortmund': '44135', 'essen': '45127',
                
                # France  
                'paris': '75001', 'marseille': '13001', 'lyon': '69001',
                'toulouse': '31000', 'nice': '06000', 'nantes': '44000',
                'strasbourg': '67000', 'montpellier': '34000', 'bordeaux': '33000',
                
                # UK
                'london': 'SW1A 1AA', 'birmingham': 'B1 1AA', 'manchester': 'M1 1AA',
                'glasgow': 'G1 1AA', 'liverpool': 'L1 1AA', 'leeds': 'LS1 1AA',
                'sheffield': 'S1 1AA', 'edinburgh': 'EH1 1AA', 'bristol': 'BS1 1AA',
                
                # Netherlands
                'amsterdam': '1011', 'rotterdam': '3011', 'the hague': '2511',
                'utrecht': '3511', 'eindhoven': '5611', 'tilburg': '5011',
                
                # Other European
                'rome': '00118', 'milan': '20121', 'naples': '80121',
                'madrid': '28001', 'barcelona': '08001', 'valencia': '46001',
                'vienna': '1010', 'zurich': '8001', 'geneva': '1201'
            }
            fallback = european_cities.get(city)
            if fallback:
                return fallback
        
        # Canadian cities
        elif country_code == 'CA':
            canadian_cities = {
                'toronto': 'M5H 2N2', 'montreal': 'H2Y 1A6', 'vancouver': 'V6B 1A1',
                'calgary': 'T2P 0W7', 'ottawa': 'K1P 1J1', 'edmonton': 'T5J 0N3',
                'mississauga': 'L5B 1M2', 'winnipeg': 'R3B 0N2', 'quebec city': 'G1R 2L3'
            }
            fallback = canadian_cities.get(city)
            if fallback:
                return fallback
        
        # Australian cities
        elif country_code == 'AU':
            australian_cities = {
                'sydney': '2000', 'melbourne': '3000', 'brisbane': '4000',
                'perth': '6000', 'adelaide': '5000', 'gold coast': '4217',
                'newcastle': '2300', 'canberra': '2601', 'sunshine coast': '4558'
            }
            fallback = australian_cities.get(city)
            if fallback:
                return fallback
        
        return 'Unknown'
    
    def _get_continent_from_code(self, continent_code: str) -> str:
        """Convert continent code to full name"""
        continent_map = {
            'AF': 'Africa',
            'AN': 'Antarctica', 
            'AS': 'Asia',
            'EU': 'Europe',
            'NA': 'North America',
            'OC': 'Oceania',
            'SA': 'South America'
        }
        return continent_map.get(continent_code, 'Unknown')
    
    def _estimate_by_first_octet(self, first_octet: int) -> Dict[str, Any]:
        """Enhanced estimation based on IPv4 first octet with better regional coverage"""
        
        base_data = {
            'country': 'Unknown',
            'country_code': 'XX',
            'region': 'Unknown',
            'region_code': 'XX',
            'city': 'Unknown',
            'zip_code': 'Unknown',
            'latitude': 0.0,
            'longitude': 0.0,
            'timezone': 'UTC',
            'currency': 'USD',
            'isp': 'Unknown ISP',
            'asn': 'Unknown',
            'confidence': 0.4
        }
        
        # Enhanced geographic distribution based on IANA allocations
        if 1 <= first_octet <= 27:  # ARIN - North America
            base_data.update({
                'country': 'United States',
                'country_code': 'US',
                'region': 'North America',
                'region_code': 'NA',
                'city': 'Unknown US City',
                'timezone': 'America/New_York',
                'currency': 'USD',
                'latitude': 39.0458,
                'longitude': -76.6413,
                'isp': 'North American ISP',
                'confidence': 0.5
            })
        elif 37 <= first_octet <= 46:  # More ARIN space
            base_data.update({
                'country': 'United States',
                'country_code': 'US',
                'region': 'North America',
                'region_code': 'NA',
                'city': 'Unknown US City',
                'timezone': 'America/Chicago',
                'currency': 'USD',
                'latitude': 41.8781,
                'longitude': -87.6298,
                'isp': 'North American ISP',
                'confidence': 0.5
            })
        elif 58 <= first_octet <= 71:  # APNIC - Asia Pacific
            base_data.update({
                'country': 'Unknown Asian Country',
                'country_code': 'XX',
                'region': 'Asia Pacific',
                'region_code': 'AP',
                'city': 'Unknown Asian City',
                'timezone': 'Asia/Singapore',
                'currency': 'USD',
                'latitude': 1.3521,
                'longitude': 103.8198,
                'isp': 'Asia Pacific ISP',
                'confidence': 0.4
            })
        elif 80 <= first_octet <= 95:  # RIPE - Europe
            base_data.update({
                'country': 'Unknown European Country',
                'country_code': 'XX',
                'region': 'Europe',
                'region_code': 'EU',
                'city': 'Unknown European City',
                'timezone': 'Europe/London',
                'currency': 'EUR',
                'latitude': 51.5074,
                'longitude': -0.1278,
                'isp': 'European ISP',
                'confidence': 0.4
            })
        elif 103 <= first_octet <= 126:  # APNIC - More Asia Pacific
            # This range includes common Indian ISP allocations
            if 103 <= first_octet <= 106:  # Indian ISP ranges
                base_data.update({
                    'country': 'India',
                    'country_code': 'IN',
                    'region': 'Maharashtra',
                    'region_code': 'MH',
                    'city': 'Mumbai',
                    'zip_code': '400001',
                    'timezone': 'Asia/Kolkata',
                    'currency': 'INR',
                    'latitude': 19.0760,
                    'longitude': 72.8777,
                    'isp': 'Reliance Jio',
                    'asn': 'AS55836',
                    'confidence': 0.7
                })
            elif 110 <= first_octet <= 115:  # More Indian ranges
                base_data.update({
                    'country': 'India',
                    'country_code': 'IN',
                    'region': 'Karnataka',
                    'region_code': 'KA',
                    'city': 'Bangalore',
                    'zip_code': '560001',
                    'timezone': 'Asia/Kolkata',
                    'currency': 'INR',
                    'latitude': 12.9716,
                    'longitude': 77.5946,
                    'isp': 'Bharti Airtel',
                    'asn': 'AS9498',
                    'confidence': 0.7
                })
            else:  # General Asian Pacific
                base_data.update({
                    'country': 'Singapore',
                    'country_code': 'SG',
                    'region': 'Asia Pacific',
                    'region_code': 'AP',
                    'city': 'Singapore',
                    'timezone': 'Asia/Singapore',
                    'currency': 'SGD',
                    'latitude': 1.3521,
                    'longitude': 103.8198,
                    'isp': 'Asia Pacific ISP',
                    'confidence': 0.5
                })
        elif 200 <= first_octet <= 223:  # LACNIC - Latin America
            base_data.update({
                'country': 'Brazil',
                'country_code': 'BR',
                'region': 'South America',
                'region_code': 'SA',
                'city': 'São Paulo',
                'timezone': 'America/Sao_Paulo',
                'currency': 'BRL',
                'latitude': -23.5505,
                'longitude': -46.6333,
                'isp': 'Latin American ISP',
                'confidence': 0.5
            })
        elif 196 <= first_octet <= 197:  # AfriNIC - Africa
            base_data.update({
                'country': 'South Africa',
                'country_code': 'ZA',
                'region': 'Africa',
                'region_code': 'AF',
                'city': 'Cape Town',
                'timezone': 'Africa/Johannesburg',
                'currency': 'ZAR',
                'latitude': -33.9249,
                'longitude': 18.4241,
                'isp': 'African ISP',
                'confidence': 0.5
            })
        else:
            # For other ranges, try to make a reasonable guess
            base_data.update({
                'country': 'Unknown',
                'country_code': 'XX',
                'region': 'Unknown',
                'region_code': 'XX',
                'city': 'Unknown',
                'timezone': 'UTC',
                'currency': 'USD',
                'isp': 'Unknown ISP',
                'confidence': 0.3
            })
        
        return base_data
    
    def _estimate_ipv6_location(self, ip_obj) -> Dict[str, Any]:
        """Enhanced IPv6 location estimation based on known prefixes"""
        ip_str = str(ip_obj)
        
        # Major IPv6 prefix mappings for better geolocation
        if ip_str.startswith('2001:4860:'):  # Google
            return {
                'country': 'United States',
                'country_code': 'US',
                'region': 'California',
                'region_code': 'CA',
                'city': 'Mountain View',
                'zip_code': '94043',
                'latitude': 37.4056,
                'longitude': -122.0775,
                'timezone': 'America/Los_Angeles',
                'currency': 'USD',
                'isp': 'Google LLC',
                'asn': 'AS15169',
                'confidence': 0.85
            }
        elif ip_str.startswith('2606:4700:'):  # Cloudflare
            return {
                'country': 'United States',
                'country_code': 'US',
                'region': 'California',
                'region_code': 'CA',
                'city': 'San Francisco',
                'zip_code': '94107',
                'latitude': 37.7621,
                'longitude': -122.3971,
                'timezone': 'America/Los_Angeles',
                'currency': 'USD',
                'isp': 'Cloudflare Inc',
                'asn': 'AS13335',
                'confidence': 0.85
            }
        elif ip_str.startswith('2a00:'):  # Europe
            return {
                'country': 'Netherlands',
                'country_code': 'NL',
                'region': 'North Holland',
                'region_code': 'NH',
                'city': 'Amsterdam',
                'zip_code': '1012',
                'latitude': 52.3702,
                'longitude': 4.8952,
                'timezone': 'Europe/Amsterdam',
                'currency': 'EUR',
                'isp': 'European IPv6 Provider',
                'asn': 'Unknown',
                'confidence': 0.5
            }
        elif ip_str.startswith('2400:'):  # Asia-Pacific
            return {
                'country': 'Singapore',
                'country_code': 'SG',
                'region': 'Central Singapore',
                'region_code': 'CS',
                'city': 'Singapore',
                'zip_code': '018989',
                'latitude': 1.2966,
                'longitude': 103.7764,
                'timezone': 'Asia/Singapore',
                'currency': 'SGD',
                'isp': 'Asia-Pacific IPv6 Provider',
                'asn': 'Unknown',
                'confidence': 0.5
            }
        else:
            # Generic IPv6 estimation
            return {
                'country': 'United States',
                'country_code': 'US',
                'region': 'Unknown',
                'region_code': 'XX',
                'city': 'Unknown',
                'zip_code': 'Unknown',
                'latitude': 39.0458,
                'longitude': -76.6413,
                'timezone': 'America/New_York',
                'currency': 'USD',
                'isp': 'IPv6 Provider',
                'asn': 'Unknown',
                'confidence': 0.3
            }
    
    def _save_database(self):
        """Save database to file"""
        try:
            os.makedirs(os.path.dirname(self.db_file), exist_ok=True)
            with open(self.db_file, 'w') as f:
                json.dump(self.db_data, f, indent=2)
        except Exception as e:
            logger.error(f"Error saving database: {str(e)}")
    
    def _save_database_async(self):
        """Save database asynchronously (simplified)"""
        # In production, this would use proper async handling
        # For now, save every 100th entry to avoid too frequent writes
        if len(self.db_data) % 100 == 0:
            self._save_database()
    
    def get_stats(self) -> Dict[str, Any]:
        """Get database statistics"""
        return {
            'total_entries': len(self.db_data),
            'fallback_entries': len(self.fallback_data),
            'last_updated': datetime.utcnow().isoformat()
        }
    
    def add_entry(self, ip: str, data: Dict[str, Any]):
        """Add or update an entry in the database"""
        try:
            self.db_data[ip] = data
            self._save_database_async()
            logger.debug(f"Added/updated entry for IP {ip}")
        except Exception as e:
            logger.error(f"Error adding entry for {ip}: {str(e)}")
