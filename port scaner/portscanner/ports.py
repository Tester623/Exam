from __future__ import annotations


def parse_ports(spec: str) -> list[int]:
    """Parse ports from '22,80,443,8000-8100' style input."""
    if not isinstance(spec, str) or not spec.strip():
        raise ValueError("port spec must be a non-empty string")

    ports: set[int] = set()

    for raw_part in spec.split(","):
        part = raw_part.strip()
        if not part:
            continue

        if "-" in part:
            left, right = part.split("-", 1)
            start = _validate_port(left.strip())
            end = _validate_port(right.strip())
            if start > end:
                raise ValueError(f"invalid range '{part}': start > end")
            ports.update(range(start, end + 1))
            continue

        ports.add(_validate_port(part))

    if not ports:
        raise ValueError("no valid ports found")

    return sorted(ports)


def normalize_ports(ports: list[int]) -> list[int]:
    if not ports:
        return []

    normalized: set[int] = set()
    for port in ports:
        if not isinstance(port, int):
            raise ValueError(f"port must be int, got {port!r}")
        normalized.add(_validate_port(str(port)))

    return sorted(normalized)


def exclude_ports(ports: list[int], excluded: list[int]) -> list[int]:
    if not excluded:
        return sorted(set(ports))
    excluded_set = set(normalize_ports(excluded))
    return [p for p in sorted(set(ports)) if p not in excluded_set]


def top_ports(limit: int) -> list[int]:
    common = [
        20,
        21,
        22,
        23,
        25,
        53,
        67,
        68,
        69,
        80,
        110,
        111,
        123,
        135,
        137,
        138,
        139,
        143,
        161,
        389,
        443,
        445,
        465,
        514,
        587,
        631,
        873,
        993,
        995,
        1080,
        1194,
        1433,
        1521,
        1723,
        1883,
        2049,
        2375,
        2376,
        3000,
        3128,
        3306,
        3389,
        3478,
        3690,
        4000,
        4040,
        4369,
        4444,
        4500,
        5000,
        5001,
        5060,
        5222,
        5432,
        5672,
        5900,
        5984,
        6379,
        6443,
        6667,
        7001,
        7070,
        7199,
        8000,
        8008,
        8080,
        8081,
        8088,
        8443,
        8888,
        9000,
        9090,
        9200,
        9300,
        9418,
        9999,
        11211,
        15672,
        25565,
        27017,
    ]
    if limit <= 0:
        raise ValueError("top ports limit must be > 0")
    return common[:limit]


def load_ports_file(path: str) -> list[int]:
    items: list[int] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            items.extend(parse_ports(value))
    return sorted(set(items))


def _validate_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise ValueError(f"invalid port '{value}'") from exc

    if not (0 <= port <= 65535):
        raise ValueError(f"port out of range: {port}")

    return port
