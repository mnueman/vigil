"""Service configuration loaded from the environment."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    env: str = "production"
    database_path: str = "/var/lib/notify/notify.db"
    template_dir: str = "/var/lib/notify/templates"
    digest_dir: str = "/var/lib/notify/digests"
    internal_token: str = ""
    allowed_senders: tuple[str, ...] = field(default_factory=tuple)

    @property
    def production(self) -> bool:
        return self.env == "production"


def load_settings(environ: dict[str, str] | None = None) -> Settings:
    environ = environ if environ is not None else dict(os.environ)
    senders = tuple(
        s.strip() for s in environ.get("NOTIFY_ALLOWED_SENDERS", "").split(",") if s.strip()
    )
    settings = Settings(
        env=environ.get("NOTIFY_ENV", "production"),
        database_path=environ.get("NOTIFY_DB", "/var/lib/notify/notify.db"),
        template_dir=environ.get("NOTIFY_TEMPLATE_DIR", "/var/lib/notify/templates"),
        digest_dir=environ.get("NOTIFY_DIGEST_DIR", "/var/lib/notify/digests"),
        internal_token=environ.get("NOTIFY_INTERNAL_TOKEN", ""),
        allowed_senders=senders,
    )
    if settings.production and len(settings.internal_token) < 32:
        raise ValueError("NOTIFY_INTERNAL_TOKEN must be at least 32 chars in production")
    return settings
