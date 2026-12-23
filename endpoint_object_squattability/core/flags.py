"""The flag and security-descriptor posture classifier.

These are the pure primitives the two surface classifiers compose: they turn a resolved
creation-flag operand, a security-descriptor posture and an object name into the small
posture decisions (is the pipe first-instance guarded, is the security descriptor
squattable, how severe, which namespace) that drive the squattability rows.  Nothing here
reads bytes or Binary Ninja objects; it works on the values :mod:`.model` validated.
"""

from __future__ import annotations

from typing import Optional

from .model import (
    OBJ_PIPE,
    OBJ_PORT,
    SD_NULL,
    SD_PERMISSIVE,
    SD_PRESENT,
    SD_UNKNOWN,
)

__all__ = (
    "FILE_FLAG_FIRST_PIPE_INSTANCE",
    "NS_GLOBAL",
    "NS_LOCAL",
    "NS_SESSION",
    "NS_SHARED_KINDS",
    "NS_UNKNOWN",
    "has_first_pipe_instance",
    "namespace_of",
    "sd_is_squattable",
    "sd_posture_severity",
)

#: FILE_FLAG_FIRST_PIPE_INSTANCE (winbase.h).  When set on the first CreateNamedPipe of a
#: name, creation fails if any instance of the pipe already exists, which defeats a
#: pre-creating squatter.  Its absence is the pipe squattability signal.
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000

NS_GLOBAL = "global"
"""The object lives in the global (cross-session) BaseNamedObjects namespace."""
NS_LOCAL = "local"
"""The object is explicitly session-local (``Local\\`` prefix)."""
NS_SESSION = "session"
"""An unprefixed name, resolved into the caller's own session BaseNamedObjects namespace."""
NS_UNKNOWN = "unknown"
"""The name could not be resolved, so the namespace is unknown."""

#: Object kinds whose namespace is machine-global regardless of any name prefix: a named
#: pipe lives under ``\\Device\\NamedPipe`` and an ALPC/LPC port under ``\\RPC Control`` or
#: the object root, both reachable across sessions.
NS_SHARED_KINDS = frozenset({OBJ_PIPE, OBJ_PORT})

#: Device-namespace name prefixes (after the leading backslashes are stripped and the name is
#: lowercased).  A mailslot (``\\.\mailslot\...`` or ``\Device\Mailslot\...``), a pipe
#: (``\\.\pipe\...`` or ``\Device\NamedPipe\...``) and anything under ``\GLOBAL??`` live in
#: one machine-wide namespace, not in a session's BaseNamedObjects.  ``\??\`` is left out:
#: it resolves through the caller's logon-session DosDevices directory first.
_DEVICE_PREFIXES = (".\\mailslot\\", ".\\pipe\\", "device\\mailslot\\", "device\\namedpipe\\", "global??\\")


def has_first_pipe_instance(flags: Optional[int]) -> Optional[bool]:
    """Whether FILE_FLAG_FIRST_PIPE_INSTANCE is set in ``flags``.

    Returns ``None`` when ``flags`` is unknown (the caller could not resolve the operand),
    so the classifier can distinguish "guard absent" from "guard unknown".
    """
    if flags is None:
        return None
    return bool(flags & FILE_FLAG_FIRST_PIPE_INSTANCE)


def sd_is_squattable(posture: str) -> bool:
    """Whether a security-descriptor posture leaves a shared-namespace object squattable.

    A NULL descriptor (token default DACL) and an explicit permissive (NULL) DACL both let
    a lower-privileged pre-creator own or open the name; an explicit present descriptor does
    not, and an unknown posture is treated as not-yet-proven (handled separately as a
    review row, never silently as squattable).
    """
    return posture in (SD_NULL, SD_PERMISSIVE)


def sd_posture_severity(posture: str) -> Optional[str]:
    """The base severity a security-descriptor posture warrants, or ``None`` when clean.

    ``permissive`` (an explicit NULL DACL granting everyone) is ``high``; ``null`` (the
    token default DACL) is ``medium``; ``unknown`` is ``low`` (a review row); ``present``
    returns ``None`` (no finding).
    """
    if posture == SD_PERMISSIVE:
        return "high"
    if posture == SD_NULL:
        return "medium"
    if posture == SD_UNKNOWN:
        return "low"
    if posture == SD_PRESENT:
        return None
    raise ValueError(f"unknown security-descriptor posture {posture!r}")


def namespace_of(name: str) -> str:
    """Classify an object name into its namespace by its prefix.

    ``Global\\`` is :data:`NS_GLOBAL`; ``Local\\`` and ``Session\\`` are :data:`NS_LOCAL`;
    a fully qualified object-manager path under ``\\BaseNamedObjects`` is global, and so is a
    device-namespace name (a mailslot or pipe path, or one under ``\\GLOBAL??``); any other
    non-empty name is the caller's own session namespace; an empty name is
    :data:`NS_UNKNOWN`.  Matching is case-insensitive and accepts both slash directions.
    """
    if not name:
        return NS_UNKNOWN
    normalized = name.replace("/", "\\").lstrip("\\")
    lowered = normalized.lower()
    if lowered.startswith("global\\"):
        return NS_GLOBAL
    if lowered.startswith(("local\\", "session\\")):
        return NS_LOCAL
    if lowered.startswith("basenamedobjects\\"):
        return NS_GLOBAL
    if lowered.startswith(_DEVICE_PREFIXES):
        return NS_GLOBAL
    return NS_SESSION
