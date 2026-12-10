"""Display model and coordinate-space contracts.

Typed dataclasses for physical display topology and coordinate transforms.
Like the contracts in :mod:`src.platform.contracts`, these carry no behaviour
beyond construction and serialization. They import no X11, mss, or numpy
dependencies — providers populate them, consumers read them.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


# ── Coordinate spaces ──────────────────────────────────────────────────


class CoordinateSpace(Enum):
    """The coordinate system a point or bbox is expressed in."""

    #: Pixels relative to the captured image frame (origin = frame 0,0).
    CAPTURE_FRAME = "capture_frame"
    #: Pixels relative to the window's top-left corner.
    WINDOW_LOCAL = "window_local"
    #: Compositor logical coordinates (DIPs; may differ from physical on HiDPI).
    LOGICAL = "logical"
    #: Raw pixels on one physical display output.
    PHYSICAL_OUTPUT = "physical_output"
    #: Absolute desktop coordinates spanning all outputs.
    DESKTOP_GLOBAL = "desktop_global"


# ── Display mode ───────────────────────────────────────────────────────


@dataclass(frozen=True)
class DisplayMode:
    """One display mode (resolution + refresh)."""

    width: int = 0
    height: int = 0
    refresh_hz: float = 0.0
    bit_depth: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> DisplayMode:
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


# ── Display output ─────────────────────────────────────────────────────


@dataclass(frozen=True)
class DisplayOutput:
    """One physical or virtual display output within the topology.

    Logical position/size are in compositor DIPs; physical position/size
    are in raw pixels. ``scale`` is physical/logical (e.g. 1.5 for 150 %
    HiDPI). ``rotation`` is clockwise degrees (0/90/180/270).
    """

    provider_id: str = ""
    name: str = ""
    # Logical geometry (compositor coordinates).
    logical_x: int = 0
    logical_y: int = 0
    logical_width: int = 0
    logical_height: int = 0
    # Physical geometry (raw pixels).
    physical_x: int = 0
    physical_y: int = 0
    physical_width: int = 0
    physical_height: int = 0
    scale: float = 1.0
    rotation: int = 0  # 0, 90, 180, 270
    primary: bool = False
    enabled: bool = True
    mode: DisplayMode = field(default_factory=DisplayMode)
    source: str = ""  # "xrandr", "mss", "wayland"
    generation: int = 0
    effective_dpi_x: int = 0
    effective_dpi_y: int = 0
    work_area: Dict[str, int] = field(default_factory=dict)

    @property
    def physical_bounds(self) -> Dict[str, int]:
        return {
            "left": self.physical_x,
            "top": self.physical_y,
            "width": self.physical_width,
            "height": self.physical_height,
        }

    def contains_point(self, x: int, y: int, *, physical: bool = True) -> bool:
        """Test whether a point falls within this output's bounds."""
        if physical:
            bx, by, bw, bh = (
                self.physical_x, self.physical_y,
                self.physical_width, self.physical_height,
            )
        else:
            bx, by, bw, bh = (
                self.logical_x, self.logical_y,
                self.logical_width, self.logical_height,
            )
        return bx <= x < bx + bw and by <= y < by + bh

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> DisplayOutput:
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        kwargs = {k: v for k, v in data.items() if k in known and k != "mode"}
        mode_data = data.get("mode")
        if isinstance(mode_data, dict):
            kwargs["mode"] = DisplayMode.from_dict(mode_data)
        return cls(**kwargs)


# ── Display model ──────────────────────────────────────────────────────


@dataclass(frozen=True)
class DisplayModel:
    """The complete display topology at one point in time.

    Carries all outputs, global desktop bounds, deterministic topology
    fingerprint, provider/DPI state, and a monotonically increasing
    ``topology_generation``.  Provider-neutral callers consume this one model;
    Windows-native diagnostic detail remains in its redacted snapshot receipt.
    """

    outputs: Tuple[DisplayOutput, ...] = ()
    global_bounds: Dict[str, int] = field(default_factory=lambda: {
        "left": 0, "top": 0, "width": 0, "height": 0,
    })
    topology_generation: int = 0
    source: str = ""  # "xrandr", "mss", "fallback"
    topology_fingerprint: str = ""
    provider_status: str = ""  # "resolved", "degraded", "unavailable"
    layout: str = ""
    dpi_awareness: Dict[str, Any] = field(default_factory=dict)

    def output_at(self, x: int, y: int, *, physical: bool = True) -> Optional[DisplayOutput]:
        """Return the output containing a point, or None."""
        for out in self.outputs:
            if out.contains_point(x, y, physical=physical):
                return out
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "outputs": [o.to_dict() for o in self.outputs],
            "global_bounds": dict(self.global_bounds),
            "topology_generation": self.topology_generation,
            "source": self.source,
            "topology_fingerprint": self.topology_fingerprint,
            "provider_status": self.provider_status,
            "layout": self.layout,
            "dpi_awareness": dict(self.dpi_awareness),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> DisplayModel:
        outputs = tuple(
            DisplayOutput.from_dict(o) for o in data.get("outputs", [])
        )
        return cls(
            outputs=outputs,
            global_bounds=data.get("global_bounds", {
                "left": 0, "top": 0, "width": 0, "height": 0,
            }),
            topology_generation=data.get("topology_generation", 0),
            source=data.get("source", ""),
            topology_fingerprint=data.get("topology_fingerprint", ""),
            provider_status=data.get("provider_status", ""),
            layout=data.get("layout", ""),
            dpi_awareness=dict(data.get("dpi_awareness") or {}),
        )


# ── Display transform ──────────────────────────────────────────────────


@dataclass(frozen=True)
class DisplayTransform:
    """Immutable transform between two coordinate spaces.

    Encapsulates the offset, scale, and rotation needed to convert points
    and bboxes from one space to another. Created by the transform factory
    (``display_transform.build_transforms``); not constructed directly by
    callers.
    """

    source_space: CoordinateSpace = CoordinateSpace.DESKTOP_GLOBAL
    destination_space: CoordinateSpace = CoordinateSpace.DESKTOP_GLOBAL
    offset_x: float = 0.0
    offset_y: float = 0.0
    scale: float = 1.0
    rotation: int = 0  # 0, 90, 180, 270
    output_id: str = ""  # which output this transform targets

    def transform_point(self, x: float, y: float) -> Tuple[float, float]:
        """Apply the transform to one point."""
        # Scale
        sx = x * self.scale
        sy = y * self.scale
        # Rotation (clockwise around origin, then offset corrects)
        if self.rotation == 90:
            sx, sy = -sy, sx
        elif self.rotation == 180:
            sx, sy = -sx, -sy
        elif self.rotation == 270:
            sx, sy = sy, -sx
        # Offset
        return sx + self.offset_x, sy + self.offset_y

    def transform_bbox(self, bbox: Dict[str, int]) -> Dict[str, float]:
        """Apply the transform to a bbox.

        For non-rotated transforms, this is a simple offset+scale of the
        rectangle. For 90/270° rotation, width and height swap.
        """
        left = bbox.get("left", 0)
        top = bbox.get("top", 0)
        width = bbox.get("width", 0)
        height = bbox.get("height", 0)
        corners = (
            self.transform_point(left, top),
            self.transform_point(left + width, top),
            self.transform_point(left, top + height),
            self.transform_point(left + width, top + height),
        )
        xs = [point[0] for point in corners]
        ys = [point[1] for point in corners]
        return {
            "left": min(xs), "top": min(ys),
            "width": max(xs) - min(xs), "height": max(ys) - min(ys),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_space": self.source_space.value,
            "destination_space": self.destination_space.value,
            "offset_x": self.offset_x,
            "offset_y": self.offset_y,
            "scale": self.scale,
            "rotation": self.rotation,
            "output_id": self.output_id,
        }


# ── Coordinate receipt ─────────────────────────────────────────────────


@dataclass
class CoordinateReceipt:
    """Evidence of one coordinate resolution.

    Returned by every coordinate conversion through the display transform
    layer. Carries enough metadata to audit *why* a point landed where it
    did, which display generation it was computed against, and what
    rounding was applied.
    """

    source_space: CoordinateSpace = CoordinateSpace.DESKTOP_GLOBAL
    destination_space: CoordinateSpace = CoordinateSpace.DESKTOP_GLOBAL
    source_point: Optional[Dict[str, float]] = None
    resolved_point: Optional[Dict[str, float]] = None
    resolved_region: Optional[Dict[str, float]] = None
    display_generation: int = 0
    output_id: str = ""
    output_ids: List[str] = field(default_factory=list)
    scale: float = 1.0
    rotation: int = 0
    rounding_rule: str = "round"  # "round", "floor", "ceil"
    topology_fingerprint: str = ""
    topology_status: str = ""
    effective_dpi_x: int = 0
    effective_dpi_y: int = 0
    global_bounds: Dict[str, int] = field(default_factory=dict)
    capture_origin: Optional[Dict[str, int]] = None
    frame_sha256: str = ""
    window_id: str = ""
    window_generation: int = 0
    window_rect: Dict[str, int] = field(default_factory=dict)
    window_output_id: str = ""
    window_dpi: int = 0
    window_awareness: str = ""
    qualified: bool = False
    refusal: str = ""
    transform_path: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["source_space"] = self.source_space.value
        d["destination_space"] = self.destination_space.value
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> CoordinateReceipt:
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        kwargs: Dict[str, Any] = {}
        for k, v in data.items():
            if k not in known:
                continue
            if k in ("source_space", "destination_space"):
                kwargs[k] = CoordinateSpace(v) if isinstance(v, str) else v
            else:
                kwargs[k] = v
        return cls(**kwargs)
