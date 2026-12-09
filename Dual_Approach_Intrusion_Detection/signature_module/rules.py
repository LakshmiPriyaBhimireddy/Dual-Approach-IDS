"""Signature rules for intrusion detection.

This module contains rule-based signatures for detecting known attack patterns.
"""


class SignatureRules:
    """Define and manage signature-based detection rules."""
    
    def __init__(self):
        """Initialize signature rules."""
        self.rules = {}
    
    def add_rule(self, rule_id, condition, attack_type):
        """Add a detection rule.
        
        Args:
            rule_id (str): Unique identifier for the rule
            condition (callable): Function to check if rule is triggered
            attack_type (str): Type of attack this rule detects
        """
        self.rules[rule_id] = {
            'condition': condition,
            'attack_type': attack_type
        }
    
    def evaluate_rules(self, data):
        """Evaluate all rules against input data.
        
        Args:
            data (dict): Input data to evaluate
            
        Returns:
            list: List of triggered rules
        """
        triggered_rules = []
        for rule_id, rule in self.rules.items():
            try:
                if rule['condition'](data):
                    triggered_rules.append({
                        'rule_id': rule_id,
                        'attack_type': rule['attack_type']
                    })
            except Exception as e:
                print(f"Error evaluating rule {rule_id}: {e}")
        return triggered_rules
