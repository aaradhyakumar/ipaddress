"""
Database models for IP geolocation API with automatic PostgreSQL setup
"""
from datetime import datetime, timedelta
import json
from flask_sqlalchemy import SQLAlchemy

def create_models(db):
    """Create database models"""
    
    class RequestLog(db.Model):
        """GDPR-compliant request logging with 24-hour retention"""
        __tablename__ = 'request_logs'
        
        id = db.Column(db.Integer, primary_key=True)
        timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
        client_ip_hash = db.Column(db.String(50), nullable=False)  # Anonymized hash
        target_country = db.Column(db.String(100))
        device_type = db.Column(db.String(20))
        expires_at = db.Column(db.DateTime, nullable=False)
        
        def __init__(self, client_ip_hash, target_country, device_type):
            self.client_ip_hash = client_ip_hash
            self.target_country = target_country
            self.device_type = device_type
            self.expires_at = datetime.utcnow() + timedelta(hours=24)
        
        def to_dict(self):
            return {
                'timestamp': self.timestamp.isoformat(),
                'client_ip_hash': self.client_ip_hash,
                'target_country': self.target_country,
                'device_type': self.device_type,
                'expires_at': self.expires_at.isoformat()
            }

    class CacheEntry(db.Model):
        """Database-backed cache for improved performance"""
        __tablename__ = 'cache_entries'
        
        id = db.Column(db.Integer, primary_key=True)
        ip_address = db.Column(db.String(45), unique=True, nullable=False)  # IPv4 and IPv6
        data = db.Column(db.Text, nullable=False)  # JSON data
        timestamp = db.Column(db.DateTime, default=datetime.utcnow)
        expires_at = db.Column(db.DateTime, nullable=False)
        access_count = db.Column(db.Integer, default=1)
        
        def __init__(self, ip_address, data, ttl_hours=24):
            self.ip_address = ip_address
            self.data = json.dumps(data)
            self.expires_at = datetime.utcnow() + timedelta(hours=ttl_hours)
        
        def get_data(self):
            """Return parsed JSON data"""
            return json.loads(self.data)
        
        def update_data(self, new_data):
            """Update cached data"""
            self.data = json.dumps(new_data)
            self.timestamp = datetime.utcnow()
            self.access_count += 1
        
        def is_expired(self):
            """Check if cache entry is expired"""
            return datetime.utcnow() > self.expires_at

    class RateLimitEntry(db.Model):
        """Rate limiting with automatic cleanup"""
        __tablename__ = 'rate_limits'
        
        id = db.Column(db.Integer, primary_key=True)
        client_ip_hash = db.Column(db.String(50), unique=True, nullable=False)
        requests_used = db.Column(db.Integer, default=0)
        requests_limit = db.Column(db.Integer, default=10000)
        reset_time = db.Column(db.DateTime, nullable=False)
        tier = db.Column(db.String(20), default='free')
        
        def __init__(self, client_ip_hash, requests_limit=10000, tier='free'):
            self.client_ip_hash = client_ip_hash
            self.requests_limit = requests_limit
            self.tier = tier
            # Reset monthly
            now = datetime.utcnow()
            if now.month == 12:
                self.reset_time = datetime(now.year + 1, 1, 1)
            else:
                self.reset_time = datetime(now.year, now.month + 1, 1)
        
        def increment_usage(self):
            """Increment request count"""
            self.requests_used += 1
            return self.requests_used
        
        def requests_remaining(self):
            """Get remaining requests"""
            return max(0, self.requests_limit - self.requests_used)
        
        def is_exceeded(self):
            """Check if rate limit exceeded"""
            return self.requests_used >= self.requests_limit
        
        def should_reset(self):
            """Check if rate limit should reset"""
            return datetime.utcnow() >= self.reset_time
        
        def to_dict(self):
            return {
                'requests_used': self.requests_used,
                'requests_limit': self.requests_limit,
                'requests_remaining': self.requests_remaining(),
                'reset_time': self.reset_time.isoformat(),
                'tier': self.tier
            }
    
    return RequestLog, CacheEntry, RateLimitEntry