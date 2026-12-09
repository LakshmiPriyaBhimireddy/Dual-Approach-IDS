"""Anomaly detection prediction logic."""

import numpy as np


class AnomalyDetector:
    """Machine learning-based anomaly detection."""
    
    def __init__(self, model=None):
        """Initialize the anomaly detector.
        
        Args:
            model: Pre-trained ML model
        """
        self.model = model
    
    def predict(self, X):
        """Predict if connections are anomalies.
        
        Args:
            X: Features to predict on
            
        Returns:
            dict: Prediction results
        """
        if self.model is None:
            return {
                'predictions': [],
                'scores': [],
                'error': 'Model not loaded'
            }
        
        try:
            predictions = self.model.predict(X)
            # For isolation forest: -1 = anomaly, 1 = normal
            anomaly_scores = self.model.score_samples(X)
            
            return {
                'predictions': predictions,
                'scores': anomaly_scores,
                'is_anomaly': predictions == -1
            }
        except Exception as e:
            return {
                'predictions': [],
                'scores': [],
                'error': str(e)
            }
    
    def set_model(self, model):
        """Set the anomaly detection model.
        
        Args:
            model: ML model instance
        """
        self.model = model
        return self
