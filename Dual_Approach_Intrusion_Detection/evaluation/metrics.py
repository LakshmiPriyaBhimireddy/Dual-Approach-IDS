"""Performance metrics for intrusion detection evaluation."""

import numpy as np
from sklearn.metrics import (
    confusion_matrix, accuracy_score, precision_score, 
    recall_score, f1_score, roc_auc_score
)


class MetricsCalculator:
    """Calculate performance metrics for intrusion detection."""
    
    @staticmethod
    def calculate_metrics(y_true, y_pred, y_scores=None):
        """Calculate comprehensive performance metrics.
        
        Args:
            y_true: True labels
            y_pred: Predicted labels
            y_scores: Prediction scores (for ROC-AUC)
            
        Returns:
            dict: Dictionary of calculated metrics
        """
        metrics = {
            'accuracy': accuracy_score(y_true, y_pred),
            'precision': precision_score(y_true, y_pred, average='weighted', zero_division=0),
            'recall': recall_score(y_true, y_pred, average='weighted', zero_division=0),
            'f1': f1_score(y_true, y_pred, average='weighted', zero_division=0),
        }
        
        # Calculate confusion matrix
        cm = confusion_matrix(y_true, y_pred)
        if cm.size == 4:  # Binary classification
            tn, fp, fn, tp = cm.ravel()
            metrics['true_negatives'] = int(tn)
            metrics['false_positives'] = int(fp)
            metrics['false_negatives'] = int(fn)
            metrics['true_positives'] = int(tp)
            
            # Calculate detection rate and false positive rate
            metrics['detection_rate'] = tp / (tp + fn) if (tp + fn) > 0 else 0
            metrics['false_positive_rate'] = fp / (fp + tn) if (fp + tn) > 0 else 0
        
        # ROC-AUC if scores provided
        if y_scores is not None:
            try:
                metrics['roc_auc'] = roc_auc_score(y_true, y_scores)
            except:
                metrics['roc_auc'] = None
        
        return metrics
    
    @staticmethod
    def calculate_detection_rate(y_true, y_pred):
        """Calculate detection rate (sensitivity/recall).
        
        Args:
            y_true: True labels
            y_pred: Predicted labels
            
        Returns:
            float: Detection rate
        """
        return recall_score(y_true, y_pred, average='weighted', zero_division=0)
    
    @staticmethod
    def calculate_fpr(y_true, y_pred):
        """Calculate false positive rate.
        
        Args:
            y_true: True labels
            y_pred: Predicted labels
            
        Returns:
            float: False positive rate
        """
        cm = confusion_matrix(y_true, y_pred)
        if cm.size == 4:
            tn, fp, fn, tp = cm.ravel()
            return fp / (fp + tn) if (fp + tn) > 0 else 0
        return 0
