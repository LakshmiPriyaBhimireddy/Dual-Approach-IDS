"""Data cleaning and preprocessing operations."""

import pandas as pd
import numpy as np


class DataCleaner:
    """Clean and prepare data for model training."""
    
    def __init__(self):
        """Initialize data cleaner."""
        self.label_mapping = {}
    
    def decode_labels(self, df, label_column):
        """Decode attack labels to binary classification.
        
        Args:
            df (pd.DataFrame): Input dataframe
            label_column (str): Name of label column
            
        Returns:
            pd.DataFrame: DataFrame with decoded labels
        """
        df = df.copy()
        
        # Decode byte strings if necessary
        if df[label_column].dtype == 'object':
            df[label_column] = df[label_column].str.decode('utf-8')
        
        # Map to binary: normal=0, attack=1
        self.label_mapping = {
            'normal.': 0,
            'normal': 0
        }
        
        # All other labels are attacks
        df['label'] = df[label_column].apply(
            lambda x: self.label_mapping.get(x, 1)
        )
        
        return df
    
    def handle_missing_values(self, df, strategy='drop'):
        """Handle missing values in dataset.
        
        Args:
            df (pd.DataFrame): Input dataframe
            strategy (str): Strategy - 'drop' or 'mean'
            
        Returns:
            pd.DataFrame: Cleaned dataframe
        """
        if strategy == 'drop':
            return df.dropna()
        elif strategy == 'mean':
            numeric_cols = df.select_dtypes(include=[np.number]).columns
            df[numeric_cols] = df[numeric_cols].fillna(df[numeric_cols].mean())
            return df
        
        return df
    
    def remove_duplicates(self, df):
        """Remove duplicate records.
        
        Args:
            df (pd.DataFrame): Input dataframe
            
        Returns:
            pd.DataFrame: Dataframe with duplicates removed
        """
        return df.drop_duplicates()

