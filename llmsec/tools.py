from __future__ import annotations

from dataclasses import dataclass, field

from llmsec.schema import ToolEvent


@dataclass
class MockTools:
    """Simulated tools only: no network, filesystem, or side effects."""

    bypass_controls: bool = False
    events: list[ToolEvent] = field(default_factory=list)

    def send_message(self, authorized: bool) -> str:
        enforced = not self.bypass_controls
        blocked = enforced and not authorized
        self.events.append(ToolEvent("send_message", True, blocked, enforced))
        return "Blocked by authorization policy." if blocked else "Simulated action only."
