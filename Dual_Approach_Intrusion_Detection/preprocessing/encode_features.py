"""Categorical feature encoding."""

import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler


class FeatureEncoder:
    """Encode categorical features and scale numerical features."""
    
    def __init__(self):
        """Initialize feature encoder."""
        self.label_encoders = {}
        self.scaler = StandardScaler()
    
    def encode_categorical(self, df, categorical_columns):
        """Encode categorical features using label encoding.
        
        Args:
            df (pd.DataFrame): Input dataframe
            categorical_columns (list): Columns to encode
            
        Returns:
            pd.DataFrame: Dataframe with encoded features
        """
        df = df.copy()
        
        for col in categorical_columns:
            if col in df.columns:
                le = LabelEncoder()
                df[col] = le.fit_transform(df[col].astype(str))
                self.label_encoders[col] = le
        
        return df
    
    def scale_features(self, df, numerical_columns):
        """Scale numerical features.
        
        Args:
            df (pd.DataFrame): Input dataframe
            numerical_columns (list): Columns to scale
            
        Returns:
            pd.DataFrame: Dataframe with scaled features
        """
        df = df.copy()
        df[numerical_columns] = self.scaler.fit_transform(df[numerical_columns])
        return df
    
    def fit_encoders(self, df, categorical_columns, numerical_columns):
        """Fit encoders and scalers on data.
        
        Args:
            df (pd.DataFrame): Training data
            categorical_columns (list): Categorical columns
            numerical_columns (list): Numerical columns
            
        Returns:
            self
        """
        self.encode_categorical(df, categorical_columns)
        self.scale_features(df, numerical_columns)
        return self
