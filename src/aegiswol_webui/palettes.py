"""Single source of truth for the instance-wide UI palettes.

IDs are lowercase English colour names, persisted in ``instance_settings.ui_palette``.
``swatch`` must match ``--aw-bar`` in ``static/app.css``; ``mdui_primary`` and
``mdui_accent`` are MDUI v1 colour tokens, not palette IDs.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Palette:
    id: str
    swatch: str
    mdui_primary: str
    mdui_accent: str


PALETTES: tuple[Palette, ...] = (
    Palette("pink", "#ff6fa5", "pink", "pink"),
    Palette("violet", "#7b1fa2", "purple", "purple"),
    Palette("indigo", "#3949ab", "indigo", "indigo"),
    Palette("teal", "#00898b", "teal", "teal"),
    Palette("blue", "#29a8ec", "light-blue", "light-blue"),
    Palette("amber", "#b45309", "orange", "amber"),
)

PALETTE_IDS = frozenset(p.id for p in PALETTES)
PALETTES_BY_ID = {p.id: p for p in PALETTES}
DEFAULT_PALETTE = PALETTES[0].id
