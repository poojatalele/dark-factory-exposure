"""Small facts shared by the service's modules."""


def package_id(ecosystem: str, name: str) -> str:
    """One string per package; these sort by ecosystem, then name."""
    return f"{ecosystem}/{name}"


def fix_days(severity: int) -> int:
    """Days a team has to fix an exposure of this severity."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    return 90 if severity >= 40 else 180
