"""Helper functions for the intrusion detection system."""

import json
import logging
from pathlib import Path


def setup_logger(log_file='logs/alerts.log'):
    """Set up logging for the system.
    
    Args:
        log_file (str): Path to log file
        
    Returns:
        logging.Logger: Configured logger
    """
    Path(log_file).parent.mkdir(parents=True, exist_ok=True)
    
    logger = logging.getLogger('IDS')
    logger.setLevel(logging.DEBUG)
    
    handler = logging.FileHandler(log_file)
    formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    
    return logger


def log_alert(logger, alert_type, connection_data, confidence):
    """Log intrusion alert.
    
    Args:
        logger: Logger instance
        alert_type (str): Type of alert
        connection_data (dict): Connection details
        confidence (float): Confidence score
    """
    alert = {
        'type': alert_type,
        'confidence': confidence,
        'connection': connection_data
    }
    logger.warning(json.dumps(alert))


def normalize_features(data, min_val=0, max_val=1):
    """Normalize features to specified range.
    
    Args:
        data: Input data to normalize
        min_val (float): Minimum value
        max_val (float): Maximum value
        
    Returns:
        Normalized data
    """
    try:
        import numpy as np
        data_min = np.min(data, axis=0)
        data_max = np.max(data, axis=0)
        normalized = (data - data_min) / (data_max - data_min + 1e-8)
        return normalized * (max_val - min_val) + min_val
    except Exception as e:
        print(f"Error normalizing features: {e}")
        return data


def get_project_root():
    """Get project root directory.
    
    Returns:
        Path: Project root path
    """
    return Path(__file__).parent.parent
