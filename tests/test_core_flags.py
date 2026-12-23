"""The flag and security-descriptor posture classifier."""

from __future__ import annotations

import pytest

from endpoint_object_squattability.core.flags import (
    FILE_FLAG_FIRST_PIPE_INSTANCE,
    NS_GLOBAL,
    NS_LOCAL,
    NS_SESSION,
    NS_UNKNOWN,
    has_first_pipe_instance,
    namespace_of,
    sd_is_squattable,
    sd_posture_severity,
)
from endpoint_object_squattability.core.model import SD_NULL, SD_PERMISSIVE, SD_PRESENT, SD_UNKNOWN


def test_first_pipe_instance_constant():
    assert FILE_FLAG_FIRST_PIPE_INSTANCE == 0x00080000


def test_has_first_pipe_instance():
    assert has_first_pipe_instance(None) is None
    assert has_first_pipe_instance(0) is False
    assert has_first_pipe_instance(0x40000003) is False
    assert has_first_pipe_instance(FILE_FLAG_FIRST_PIPE_INSTANCE) is True
    assert has_first_pipe_instance(FILE_FLAG_FIRST_PIPE_INSTANCE | 0x3) is True


def test_sd_is_squattable():
    assert sd_is_squattable(SD_NULL) is True
    assert sd_is_squattable(SD_PERMISSIVE) is True
    assert sd_is_squattable(SD_PRESENT) is False
    assert sd_is_squattable(SD_UNKNOWN) is False


def test_sd_posture_severity():
    assert sd_posture_severity(SD_PERMISSIVE) == "high"
    assert sd_posture_severity(SD_NULL) == "medium"
    assert sd_posture_severity(SD_UNKNOWN) == "low"
    assert sd_posture_severity(SD_PRESENT) is None
    with pytest.raises(ValueError):
        sd_posture_severity("bogus")


def test_namespace_of():
    assert namespace_of("") == NS_UNKNOWN
    assert namespace_of("Global\\Foo") == NS_GLOBAL
    assert namespace_of("global\\foo") == NS_GLOBAL
    assert namespace_of("Local\\Foo") == NS_LOCAL
    assert namespace_of("Session\\1\\Foo") == NS_LOCAL
    assert namespace_of("MyEvent") == NS_SESSION
    assert namespace_of("\\BaseNamedObjects\\Foo") == NS_GLOBAL
    assert namespace_of("/Global/slashes") == NS_GLOBAL


@pytest.mark.parametrize(
    "name",
    [
        "\\\\.\\mailslot\\m",
        "\\\\.\\MailSlot\\dir\\m",
        "//./mailslot/m",
        "\\\\.\\pipe\\p",
        "\\Device\\Mailslot\\m",
        "\\Device\\NamedPipe\\p",
        "\\GLOBAL??\\Foo",
    ],
)
def test_namespace_of_device_paths_is_global(name):
    """Mailslots, pipe paths and \\GLOBAL?? names are machine-wide, not session-local."""
    assert namespace_of(name) == NS_GLOBAL


def test_namespace_of_dos_devices_and_lookalikes_stay_session():
    assert namespace_of("\\??\\Foo") == NS_SESSION  # the logon-session DosDevices first
    assert namespace_of("mailslot\\m") == NS_SESSION
    assert namespace_of("Devices\\x") == NS_SESSION
