import torch
import torch.nn as nn


class CyberSentinelModel(nn.Module):
    """
    Deep Learning Neural Network for
    CyberSentinel-AI Intrusion Detection
    """

    def __init__(self, input_size, num_classes=2):
        super(CyberSentinelModel, self).__init__()

        self.network = nn.Sequential(

            # Input Layer
            nn.Linear(input_size, 128),
            nn.ReLU(),
            nn.BatchNorm1d(128),
            nn.Dropout(0.3),

            # Hidden Layer 1
            nn.Linear(128, 64),
            nn.ReLU(),
            nn.BatchNorm1d(64),
            nn.Dropout(0.3),

            # Hidden Layer 2
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Dropout(0.2),

            # Output Layer
            nn.Linear(32, num_classes)
        )

    def forward(self, x):
        return self.network(x)