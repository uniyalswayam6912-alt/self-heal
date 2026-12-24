from urllib.parse import urlparse

import httpx


def refresh_oauth_token(
    token_url: str,
    refresh_token: str,
    client_id: str,
    client_secret: str,
    timeout: float = 10.0,
) -> dict:
    parsed = urlparse(token_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Invalid OAuth token URL")

    response = httpx.post(
        token_url,
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
            "client_secret": client_secret,
        },
        timeout=timeout,
    )

    response.raise_for_status()
    data = response.json()
    if not isinstance(data, dict):
        raise ValueError("OAuth token endpoint returned a non-object response")
    return data
