"""Machine learning model training for anomaly detection."""

import pickle
from pathlib import Path


class ModelTrainer:
    """Train machine learning models for anomaly detection."""
    
    def __init__(self, model_type='isolation_forest'):
        """Initialize the model trainer.
        
        Args:
            model_type (str): Type of ML model to use
        """
        self.model_type = model_type
        self.model = None
    
    def train(self, X_train, y_train=None):
        """Train the anomaly detection model.
        
        Args:
            X_train: Training features
            y_train: Training labels (optional for unsupervised learning)
            
        Returns:
            self: Trained model trainer instance
        """
        try:
            if self.model_type == 'isolation_forest':
                from sklearn.ensemble import IsolationForest
                self.model = IsolationForest(contamination=0.1, random_state=42)
                self.model.fit(X_train)
            elif self.model_type == 'one_class_svm':
                from sklearn.svm import OneClassSVM
                self.model = OneClassSVM(gamma='auto')
                self.model.fit(X_train)
            else:
                raise ValueError(f"Unsupported model type: {self.model_type}")
            
            return self
        except Exception as e:
            print(f"Error training model: {e}")
            raise
    
    def save_model(self, filepath):
        """Save trained model to disk.
        
        Args:
            filepath (str): Path to save the model
        """
        Path(filepath).parent.mkdir(parents=True, exist_ok=True)
        with open(filepath, 'wb') as f:
            pickle.dump(self.model, f)
    
    def load_model(self, filepath):
        """Load trained model from disk.
        
        Args:
            filepath (str): Path to the saved model
        """
        with open(filepath, 'rb') as f:
            self.model = pickle.load(f)
        return self

