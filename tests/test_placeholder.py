from four_monkeys_api import __version__


def test_package_importable() -> None:
    """Guards CI (pytest) against zero-tests failure until F3 adds real backend logic."""
    assert __version__ == "0.0.0"
