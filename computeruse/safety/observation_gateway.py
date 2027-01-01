"""Compatibility names for the canonical dispatcher in safety.gateway.

There is no backend or submit implementation in this module.
"""

from safety.gateway import (AUTHORIZED, DENIED, EXECUTED, STALE_OBSERVATION,
                            ActionRequest, DispatchRequest, InputGateway,
                            Observation)

ObservationGateway = InputGateway
