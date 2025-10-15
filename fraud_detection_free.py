"""Fraud detection module - stub for compatibility"""

class FraudDetector:
    def analyze(self, ip, geo_data=None):
        """Stub function"""
        return {
            'fraud_score': 0,
            'is_fraud': False,
            'risk_level': 'low',
            'confidence': 50
        }
    
    def analyze_fraud_risk(self, ip, geo_data=None):
        """Stub function - alias"""
        return self.analyze(ip, geo_data)

fraud_detector = FraudDetector()
