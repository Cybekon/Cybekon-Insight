import os
import re
from dataclasses import dataclass


CHECKPOINT_VERSION = 1


class CheckpointError(ValueError):
    """Stored progress cannot safely be used or advanced."""


@dataclass(frozen=True)
class Checkpoint:
    source: str
    identity: str
    generation: str
    offset: int
    anchor: str
    skip_fragment: bool = False
    version: int = CHECKPOINT_VERSION

    def __post_init__(self) -> None:
        if type(self.version) is not int or self.version != CHECKPOINT_VERSION:
            raise CheckpointError("Unsupported log checkpoint version.")
        if (
            not isinstance(self.source, str)
            or not os.path.isabs(self.source)
            or "\x00" in self.source
            or not isinstance(self.identity, str)
            or not re.fullmatch(r"\d+:[1-9]\d*:-?\d+", self.identity, re.ASCII)
            or not isinstance(self.generation, str)
            or not re.fullmatch(r"[0-9a-f]{32}", self.generation)
            or type(self.offset) is not int
            or not 0 <= self.offset <= 2**63 - 1
            or not isinstance(self.anchor, str)
            or not re.fullmatch(r"[0-9a-f]{64}", self.anchor)
            or type(self.skip_fragment) not in (bool, int)
            or self.skip_fragment not in (0, 1)
            or (self.skip_fragment and self.offset == 0)
        ):
            raise CheckpointError("Invalid log checkpoint.")


@dataclass(frozen=True)
class Progress:
    previous: Checkpoint | None
    current: Checkpoint
