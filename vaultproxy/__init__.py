"""VaultProxy public package exports."""

from vaultproxy.api import mask, mask_image, restore
from vaultproxy.detectors.base import DetectorSpec
from vaultproxy.vault import RequestVault

__version__ = "0.3.5"

__all__ = [
    "DetectorSpec",
    "RequestVault",
    "__version__",
    "mask",
    "mask_image",
    "restore",
]
