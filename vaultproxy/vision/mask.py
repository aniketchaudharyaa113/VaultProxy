"""Visual masking of detected sensitive entities using RequestVault tokens."""

from vaultproxy.vault import RequestVault
from vaultproxy.vision.detect import VisionEntity


def mask_image(
    image_bytes: bytes,
    entities: list[VisionEntity],
    vault: RequestVault,
) -> tuple[bytes, dict[str, int], list[str]]:
    """Draw opaque redaction boxes with RequestVault token labels over detected entities.

    Returns:
        (masked_png_bytes, per_image_type_counts, raw_masked_values)
    """
    raise NotImplementedError("Vision image masking is not yet implemented.")
