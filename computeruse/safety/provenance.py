"""Separate observed UI data from broker-held control authority.

The request client may carry UntrustedObservation values. It never receives
the Cerberus object or a TrustedControlPlane. This is a data-origin boundary,
not a sandbox for arbitrary Python code running inside the broker.
"""

from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType

from safety.gateway import Observation
from safety.supervisor import Cerberus


class Origin(str, Enum):
    UNTRUSTED_UI = "UNTRUSTED_UI"
    TRUSTED_CONTROL = "TRUSTED_CONTROL"


def _freeze_ui(value: object, depth: int = 0) -> object:
    """Copy data-only payloads; reject objects that could carry capabilities."""
    if depth > 32:
        raise ValueError("UI payload nesting limit exceeded")
    if type(value) in (str, bytes, bool, int, float, type(None)):
        return value
    if type(value) is bytearray:
        return bytes(value)
    if type(value) in (list, tuple):
        return tuple(_freeze_ui(item, depth + 1) for item in value)
    if type(value) in (dict, MappingProxyType):
        if any(type(key) is not str for key in value):
            raise TypeError("UI mapping keys must be strings")
        return MappingProxyType({key: _freeze_ui(item, depth + 1)
                                 for key, item in value.items()})
    raise TypeError("UI payload must be data, not a control object")


def _plain_ui(value: object) -> object:
    """Make a detached, data-only copy for a transport serializer."""
    if type(value) is MappingProxyType:
        return {key: _plain_ui(item) for key, item in value.items()}
    if type(value) is tuple:
        return [_plain_ui(item) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class UntrustedObservation:
    observation: Observation
    payload: object
    source: Origin = field(default=Origin.UNTRUSTED_UI, init=False)

    def __post_init__(self) -> None:
        if type(self.observation) is not Observation:
            raise TypeError("payload needs canonical observation metadata")
        object.__setattr__(self, "payload", _freeze_ui(self.payload))

    def to_wire(self) -> dict[str, object]:
        return {"source": Origin.UNTRUSTED_UI.value,
                "payload": _plain_ui(self.payload)}


class ScreenObservationAdapter:
    """The only production conversion from raw UI data to planner-visible data."""

    @staticmethod
    def freeze_raw(raw_ui: object) -> object:
        if raw_ui is None:
            raise ValueError("missing UI payload")
        return _freeze_ui(raw_ui)

    @staticmethod
    def ingest(observation: Observation, raw_ui: object) -> UntrustedObservation:
        return UntrustedObservation(observation,
                                    ScreenObservationAdapter.freeze_raw(raw_ui))

    @staticmethod
    def from_wire(observation: Observation, wire: object) -> UntrustedObservation:
        if (type(wire) is not dict or set(wire) != {"source", "payload"}
                or type(wire["source"]) is not str
                or wire["source"] != Origin.UNTRUSTED_UI.value):
            raise ValueError("unknown or missing UI provenance")
        return ScreenObservationAdapter.ingest(observation, wire["payload"])


@dataclass(frozen=True, slots=True)
class TrustedControlContext:
    """Opaque broker-local capability. Textual fields cannot reproduce its seal."""

    _seal: object
    _supervisor: Cerberus
    _epoch: str

    @property
    def source(self) -> Origin:
        return Origin.TRUSTED_CONTROL


class TrustedControlPlane:
    """Broker-private authority check; no UI or request IPC issues contexts."""

    def __init__(self, supervisor: Cerberus):
        if type(supervisor) is not Cerberus:
            raise TypeError("control plane requires the broker supervisor")
        self._supervisor = supervisor
        self._seal = object()

    def issue_broker_context(self, supervisor: Cerberus) -> TrustedControlContext:
        """Called only by the broker's local, user-authorized control adapter."""
        if supervisor is not self._supervisor:
            raise PermissionError("not the broker supervisor")
        return TrustedControlContext(self._seal, supervisor, supervisor._epoch)

    def accepts(self, candidate: object) -> bool:
        return (type(candidate) is TrustedControlContext
                and candidate._seal is self._seal
                and candidate._supervisor is self._supervisor
                and candidate._epoch == self._supervisor._epoch)

    def arm_local(self, candidate: object) -> bool:
        """Only an exact broker context can reach existing Cerberus arming."""
        return self.accepts(candidate) and self._supervisor.arm_local()
