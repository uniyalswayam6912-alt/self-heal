import os

from cryptography.fernet import Fernet


def _get_fernet() -> Fernet:
    key = os.getenv("INTEGRATION_ENCRYPTION_KEY", "").strip()
    if not key:
        raise RuntimeError(
            "INTEGRATION_ENCRYPTION_KEY environment variable is not configured"
        )
    try:
        return Fernet(key.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise RuntimeError(
            "INTEGRATION_ENCRYPTION_KEY is not a valid Fernet key"
        ) from exc


def encrypt_credential(value: str) -> str:
    return _get_fernet().encrypt(value.encode("utf-8")).decode("utf-8")


def decrypt_credential(value: str) -> str:
    return _get_fernet().decrypt(value.encode("utf-8")).decode("utf-8")
