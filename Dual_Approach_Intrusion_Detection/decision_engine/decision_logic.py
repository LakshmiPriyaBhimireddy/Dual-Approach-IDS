"""Decision logic combining signature-based and anomaly-based detection."""


class DecisionEngine:
    """Combine results from signature and anomaly detectors."""
    
    def __init__(self, signature_weight=0.5, anomaly_weight=0.5):
        """Initialize the decision engine.
        
        Args:
            signature_weight (float): Weight for signature-based detection
            anomaly_weight (float): Weight for anomaly-based detection
        """
        self.signature_weight = signature_weight
        self.anomaly_weight = anomaly_weight
    
    def make_decision(self, signature_result, anomaly_result, threshold=0.5):
        """Make final intrusion detection decision.
        
        Args:
            signature_result (dict): Result from signature detector
            anomaly_result (dict): Result from anomaly detector
            threshold (float): Confidence threshold for detection
            
        Returns:
            dict: Final decision and confidence score
        """
        signature_confidence = signature_result.get('confidence', 0)
        anomaly_confidence = anomaly_result.get('score', 0) if isinstance(anomaly_result.get('score'), (int, float)) else 0
        
        # Normalize anomaly confidence to 0-1 range
        anomaly_confidence = max(0, min(1, (anomaly_confidence + 1) / 2))
        
        # Weighted combination
        combined_confidence = (self.signature_weight * signature_confidence + 
                             self.anomaly_weight * anomaly_confidence)
        
        is_intrusion = combined_confidence >= threshold
        
        return {
            'is_intrusion': is_intrusion,
            'combined_confidence': combined_confidence,
            'signature_confidence': signature_confidence,
            'anomaly_confidence': anomaly_confidence,
            'signature_triggered': signature_result.get('is_attack', False),
            'anomaly_triggered': anomaly_result.get('is_anomaly', False)
        }
    
    def set_weights(self, signature_weight, anomaly_weight):
        """Adjust detection weights.
        
        Args:
            signature_weight (float): New signature weight
            anomaly_weight (float): New anomaly weight
        """
        total = signature_weight + anomaly_weight
        self.signature_weight = signature_weight / total
        self.anomaly_weight = anomaly_weight / total
