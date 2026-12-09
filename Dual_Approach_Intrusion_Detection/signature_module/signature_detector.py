"""Signature-based intrusion detection logic."""

from .rules import SignatureRules


class SignatureDetector:
    """Rule-based intrusion detection using signatures."""
    
    def __init__(self):
        """Initialize the signature detector."""
        self.rules = SignatureRules()
        self._initialize_default_rules()
    
    def _initialize_default_rules(self):
        """Initialize default attack detection rules."""
        # Example: Detect port scanning patterns
        def port_scan_rule(data):
            return data.get('num_failed_logins', 0) > 5
        
        self.rules.add_rule('port_scan', port_scan_rule, 'port_scan')
        
        # Example: Detect buffer overflow attempts
        def buffer_overflow_rule(data):
            return data.get('dst_bytes', 0) > 1000000
        
        self.rules.add_rule('buffer_overflow', buffer_overflow_rule, 'buffer_overflow')
    
    def detect(self, connection_data):
        """Detect intrusions based on signatures.
        
        Args:
            connection_data (dict): Network connection data
            
        Returns:
            dict: Detection results with triggered rules
        """
        triggered_rules = self.rules.evaluate_rules(connection_data)
        
        return {
            'is_attack': len(triggered_rules) > 0,
            'triggered_rules': triggered_rules,
            'confidence': len(triggered_rules) / max(len(self.rules.rules), 1)
        }
