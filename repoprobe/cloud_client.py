"""Future hosted-service interface. Intentionally non-functional in v0.1.0.

There is no real, documented hosted API contract yet. This module defines the
boundary so that a future ``repoprobe audit PATH --cloud`` can be added without
coupling the local CLI to any network service. No network call is made here,
and no API key is required for any local functionality.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Dict, Optional

SERVICE_CONTRACT_VERSION = "0.0-draft"


@dataclass
class CloudClient:
    api_key_env: str = "REPOPROBE_API_KEY"
    base_url: str = "https://api.repoprobe.dev/v1"

    @classmethod
    def from_env(cls) -> "CloudClient":
        return cls(base_url=os.environ.get("REPOPROBE_API_URL", "https://api.repoprobe.dev/v1"))

    def supported(self) -> bool:
        return False

    def status(self) -> Dict[str, Any]:
        return {
            "supported": False,
            "contract_version": SERVICE_CONTRACT_VERSION,
            "reason": "no documented hosted service contract exists in v0.1.0",
        }

    def audit(self, *args: Any, **kwargs: Any) -> None:
        raise NotImplementedError(
            "Cloud auditing is a future capability. Run a local audit instead: "
            "repoprobe audit PATH (no API key required)."
        )
