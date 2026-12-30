"""CLI entry point for NOCTURNE."""

from __future__ import annotations

from .ui.app import NocturneApp


def main() -> None:
    """Launch the NOCTURNE Textual dashboard."""
    app = NocturneApp()
    app.run()


if __name__ == "__main__":
    main()
