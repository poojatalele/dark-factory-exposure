"""Which top-level packages bring each running package in."""


def via(required_by_package: dict) -> dict:
    """Map each running package to the names of the top-level packages reaching it.

    `required_by_package` maps each running package id to the ids it requires;
    ids that are not running are ignored. A package nobody running requires is
    top-level and reaches itself.
    """
    running = required_by_package.keys()
    required = {other for wanted in required_by_package.values() for other in wanted}
    found = {package: [] for package in running}
    for top in sorted(running - required):
        reached, pending = {top}, [top]
        while pending:
            for other in required_by_package[pending.pop()]:
                if other in running and other not in reached:
                    reached.add(other)
                    pending.append(other)
        name = top.partition("/")[2]
        for package in reached:
            found[package].append(name)
    return found
