"""Model comparison and visualization utilities."""

import pandas as pd
from pathlib import Path


class ModelComparator:
    """Compare performance of different detection models."""
    
    def __init__(self):
        """Initialize model comparator."""
        self.results = {}
    
    def add_result(self, model_name, metrics):
        """Add model evaluation results.
        
        Args:
            model_name (str): Name of the model
            metrics (dict): Performance metrics
        """
        self.results[model_name] = metrics
    
    def create_comparison_table(self):
        """Create comparison table of all models.
        
        Returns:
            pd.DataFrame: Comparison table
        """
        if not self.results:
            return pd.DataFrame()
        
        df = pd.DataFrame(self.results).T
        return df.round(4)
    
    def save_comparison_table(self, filepath):
        """Save comparison table to CSV.
        
        Args:
            filepath (str): Output file path
        """
        df = self.create_comparison_table()
        Path(filepath).parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(filepath)
    
    def get_best_model(self, metric='f1'):
        """Get best performing model based on metric.
        
        Args:
            metric (str): Metric to use for comparison
            
        Returns:
            tuple: (model_name, metric_value)
        """
        if not self.results:
            return None, None
        
        best_model = max(self.results.items(), 
                        key=lambda x: x[1].get(metric, 0))
        return best_model[0], best_model[1].get(metric)
