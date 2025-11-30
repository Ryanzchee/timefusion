from __future__ import annotations

import abc
from typing import List, Dict, Any, Optional

from .schema import TimefusionEvent


class ArtifactParser(abc.ABC):
    """Base class for artefact parsers.

    Implementations should parse a given input path (file or directory)
    and return a list of normalized TimefusionEvent items.
    """

    name: str = ""
    slug: str = ""
    produces_event_type: str = "artifact_event"

    @abc.abstractmethod
    def parse(self, target_path: str, host: Optional[str] = None) -> List[TimefusionEvent]:
        raise NotImplementedError

    def auto_detect(self, path: str) -> bool:
        """Optional auto-detection hook for parsers to determine if a given path is compatible."""
        return False


_REGISTRY: Dict[str, ArtifactParser] = {}


def register_parser(parser_cls: type[ArtifactParser]) -> type[ArtifactParser]:
    instance = parser_cls()
    if not instance.slug:
        raise ValueError(f"Parser {parser_cls.__name__} must define a non-empty slug")
    _REGISTRY[instance.slug] = instance
    return parser_cls


def available_parsers() -> Dict[str, ArtifactParser]:
    return dict(_REGISTRY)


def get_parser(slug: str) -> ArtifactParser:
    if slug not in _REGISTRY:
        raise KeyError(f"Parser '{slug}' not registered")
    return _REGISTRY[slug]