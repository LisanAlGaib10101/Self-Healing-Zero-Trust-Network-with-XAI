"""Backend-wide captive portal state (sessions live in memory: restarting the
backend signs every host out, which is the safe direction for zero trust)."""

from security.zero_trust.captive_portal import PortalSettings, SessionStore, load_portal_settings

portal_store = SessionStore(load_portal_settings())


def portal_settings() -> PortalSettings:
    return portal_store.settings
