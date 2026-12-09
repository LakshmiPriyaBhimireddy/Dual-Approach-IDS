"""Load and parse ARFF files for KDD Cup datasets."""

import pandas as pd
from pathlib import Path


class DataLoader:
    """Load and parse ARFF format datasets."""
    
    def __init__(self, dataset_path):
        """Initialize data loader.
        
        Args:
            dataset_path (str): Path to dataset directory
        """
        self.dataset_path = Path(dataset_path)
    
    def load_arff(self, filename):
        """Load ARFF format file.
        
        Args:
            filename (str): Name of ARFF file
            
        Returns:
            pd.DataFrame: Loaded dataset
        """
        filepath = self.dataset_path / filename
        
        try:
            from scipy.io import arff
            data, meta = arff.loadarff(filepath)
            df = pd.DataFrame(data)
            return df
        except Exception as e:
            print(f"Error loading ARFF file {filename}: {e}")
            return None
    
    def load_training_data(self):
        """Load KDD training dataset.
        
        Returns:
            pd.DataFrame: Training data
        """
        return self.load_arff('KDDTrain+.arff')
    
    def load_test_data(self):
        """Load KDD test dataset.
        
        Returns:
            pd.DataFrame: Test data
        """
        return self.load_arff('KDDTest+.arff')
    
    def load_test_21(self):
        """Load KDD test-21 dataset (zero-day attacks).
        
        Returns:
            pd.DataFrame: Test-21 data
        """
        return self.load_arff('KDDTest-21.arff')

