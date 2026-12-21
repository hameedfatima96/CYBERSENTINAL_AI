from pathlib import Path
import joblib
from sklearn.preprocessing import StandardScaler


class CyberSentinelPreprocessor:
    """
    Handles preprocessing and feature scaling
    for CyberSentinel-AI.
    """

    def __init__(self):
        self.scaler = StandardScaler()

    def fit_transform(self, X):
        return self.scaler.fit_transform(X)

    def transform(self, X):
        return self.scaler.transform(X)

    def save(self, filepath):
        filepath = Path(filepath)
        filepath.parent.mkdir(parents=True, exist_ok=True)

        joblib.dump(self.scaler, filepath)

    def load(self, filepath):
        self.scaler = joblib.load(filepath)