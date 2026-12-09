"""Main entry point for the Dual Approach Intrusion Detection System."""

import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from preprocessing.load_data import DataLoader
from signature_module.signature_detector import SignatureDetector
from anomaly_module.anomaly_detector import AnomalyDetector
from decision_engine.decision_logic import DecisionEngine
from evaluation.metrics import MetricsCalculator
from utils.helpers import setup_logger, log_alert


def main():
    """Main execution function."""
    print("Starting Dual Approach Intrusion Detection System...")
    
    # Setup logging
    logger = setup_logger('logs/alerts.log')
    
    try:
        # Initialize components
        signature_detector = SignatureDetector()
        anomaly_detector = AnomalyDetector()
        decision_engine = DecisionEngine()
        
        print("✓ Detection components initialized")
        print("✓ System ready for deployment")
        
        return True
        
    except Exception as e:
        print(f"✗ Error during initialization: {e}")
        logger.error(f"Initialization error: {e}")
        return False


if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
