"""Explicit child-process environment policy shared by model CLI adapters."""

import os
import re


# Windows process startup, user profile, terminal, and local runtime discovery.
# Other parent variables are omitted unless a caller deliberately adds a benign name.
BASE_ALLOWED = frozenset({
    "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP",
    "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
    "PROGRAMDATA", "CODEX_HOME", "HOME", "LANG", "LC_ALL", "TERM",
    "NO_COLOR", "PYTHONIOENCODING", "PYTHONUTF8", "VIRTUAL_ENV",
    "XDG_CONFIG_HOME", "XDG_STATE_HOME", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE",
})
SENSITIVE_NAME = re.compile(
    r"(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL|PRIVATE|COOKIE|"
    r"AUTH(?:ORIZATION)?|BILLING|PAYMENT)", re.IGNORECASE)
ANTHROPIC_BILLING = frozenset({"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"})


def sanitized_child_environment(source=None, *, allowed_names=(), reject_anthropic_billing=False):
    """Copy only named noncredential variables; never return the parent mapping."""
    values = os.environ if source is None else source
    if reject_anthropic_billing and any(
        name.upper() in ANTHROPIC_BILLING and value for name, value in values.items()
    ):
        raise ValueError("unexpected Anthropic API billing environment")
    allowed = BASE_ALLOWED | {name.upper() for name in allowed_names}
    return {
        name: value for name, value in values.items()
        if name.upper() in allowed and not SENSITIVE_NAME.search(name)
        and isinstance(value, str)
    }
