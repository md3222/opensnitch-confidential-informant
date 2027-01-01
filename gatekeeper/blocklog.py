"""In-memory history of connections that OpenSnitch blocked.

opensnitchd reports statistics about once a second.  They contain two useful
things:

* ``events``: full details of every connection decided by a permission.
* counters (``rule_misses``, ``by_executable``, ...): these also count
  connections that matched no permission and got the daemon's default action.

OpenSnitch 1.6.9 asks about one connection at a time.  Anything unknown that
arrives meanwhile is given the default action without a prompt and without an
event.  Comparing two reports still shows which app it was, and, when only one
app was affected, usually where it was going.

Nothing here is written to disk.
"""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field

from .proto_bridge import ACTION_ALLOW, clone

REASON_RULE = "rule"
REASON_NO_ANSWER = "no_answer"
REASON_NOT_ASKED = "not_asked"

MAX_ENTRIES = 200
# The timeout of a prompt and the counter for that same connection arrive
# separately, in either order.  Treat them as one block within this window.
_PAIR_SECONDS = 5.0


@dataclass
class BlockEntry:
    key: tuple
    path: str
    args: tuple
    destination: str
    reason: str
    rule_name: str = ""
    connection: object | None = None
    count: int = 0
    last_at: float = 0.0


@dataclass
class _Baseline:
    misses: int = 0
    uptime: int = 0
    executables: dict = field(default_factory=dict)
    hosts: dict = field(default_factory=dict)
    addresses: dict = field(default_factory=dict)


def _increase(now: dict, before: dict) -> Counter:
    return Counter(
        {k: v - before.get(k, 0) for k, v in now.items() if v > before.get(k, 0)}
    )


class BlockLog:
    def __init__(self) -> None:
        self._entries: dict[tuple, BlockEntry] = {}
        self._baselines: dict[str, _Baseline] = {}
        self._seen_missed: set[int] = set()
        # path -> (time, host and address) of prompt timeouts not yet matched
        # to a counter.
        self._timeouts: dict[str, list[tuple[float, set]]] = {}
        # path -> (time, key) of recent counter-only blocks.
        self._recent_unasked: dict[str, list[tuple[float, tuple]]] = {}

    def entries(self) -> list[BlockEntry]:
        """Newest first."""
        return sorted(self._entries.values(), key=lambda e: -e.last_at)

    def clear(self) -> None:
        # Baselines stay, so old blocks are not counted again.
        self._entries.clear()
        self._recent_unasked.clear()

    def _add(
        self, path, args, destination, reason, rule_name, connection, count, now
    ) -> tuple:
        key = (path, destination, reason, rule_name)
        entry = self._entries.get(key)
        if entry is None:
            entry = BlockEntry(
                key, path, tuple(args), destination, reason, rule_name, connection
            )
            self._entries[key] = entry
        entry.count += count
        entry.last_at = now
        while len(self._entries) > MAX_ENTRIES:
            oldest = min(self._entries.values(), key=lambda e: e.last_at)
            del self._entries[oldest.key]
        return key

    @staticmethod
    def _describe(connection) -> tuple[str, tuple, str]:
        path = str(getattr(connection, "process_path", "") or "")
        args = tuple(getattr(connection, "process_args", ()) or ())
        destination = str(
            getattr(connection, "dst_host", "")
            or getattr(connection, "dst_ip", "")
            or ""
        )
        return path, args, destination

    def add_stats(
        self, peer: str, stats, default_blocks: bool, now: float | None = None
    ) -> bool:
        """Record blocks from one statistics report; True when any were added.

        ``default_blocks`` says whether the daemon's default action is a block.
        If it allows, unasked connections went through and are not recorded.
        """
        now = time.time() if now is None else now
        changed = False
        reported_exe: Counter = Counter()
        reported_host: Counter = Counter()
        reported_ip: Counter = Counter()
        for event in stats.events:
            conn = event.connection
            path, args, destination = self._describe(conn)
            reported_exe[path] += 1
            reported_host[str(conn.dst_host)] += 1
            reported_ip[str(conn.dst_ip)] += 1
            if not event.HasField("rule") or event.rule.action in ("", ACTION_ALLOW):
                continue
            self._add(
                path, args, destination, REASON_RULE, str(event.rule.name),
                clone(conn), 1, now,
            )
            changed = True

        current = _Baseline(
            misses=int(stats.rule_misses),
            uptime=int(stats.uptime),
            executables=dict(stats.by_executable),
            hosts=dict(stats.by_host),
            addresses=dict(stats.by_address),
        )
        before = self._baselines.get(peer)
        self._baselines[peer] = current
        if (
            before is None
            or current.misses <= before.misses
            or current.uptime < before.uptime
            or not default_blocks
        ):
            return changed

        budget = current.misses - before.misses
        apps = _increase(current.executables, before.executables) - reported_exe
        hosts = _increase(current.hosts, before.hosts) - reported_host
        addresses = _increase(current.addresses, before.addresses) - reported_ip
        if sum(apps.values()) > budget and len(apps) > 1:
            # Some events were lost, so allowed connections are mixed in.
            # Say that something was blocked without blaming an app.
            apps = Counter({"": budget})
            hosts = addresses = Counter()
        destination = ""
        if len(apps) == 1 and sum(apps.values()) <= budget:
            # Only name a place when it cannot belong to another app.
            places = hosts or addresses
            if len(places) == 1:
                destination = next(iter(places))
        for path, count in apps.items():
            count = min(count, budget)
            budget -= count
            count -= self._take_timeouts(path, destination, count, now)
            if count <= 0:
                continue
            key = self._add(
                path, (), destination, REASON_NOT_ASKED, "", None, count, now
            )
            recent = [
                item
                for item in self._recent_unasked.get(path, [])
                if now - item[0] <= _PAIR_SECONDS
            ]
            self._recent_unasked[path] = recent + [(now, key)]
            changed = True
        return changed

    def _take_timeouts(
        self, path: str, destination: str, limit: int, now: float
    ) -> int:
        used = 0
        keep = []
        for at, places in self._timeouts.pop(path, []):
            if now - at > _PAIR_SECONDS:
                continue
            if used < limit and (not destination or destination in places):
                used += 1
            else:
                keep.append((at, places))
        if keep:
            self._timeouts[path] = keep
        return used

    def add_missed(
        self, missed, default_blocks: bool, now: float | None = None
    ) -> bool:
        """Record prompts that ran out of time."""
        now = time.time() if now is None else now
        changed = False
        for item in missed:
            token = int(item.token)
            if token in self._seen_missed:
                continue
            self._seen_missed.add(token)
            if not item.expired or not default_blocks:
                continue
            path, args, destination = self._describe(item.connection)
            self._add(
                path, args, destination, REASON_NO_ANSWER, "",
                clone(item.connection), 1, float(item.missed_at),
            )
            changed = True
            places = {str(item.connection.dst_host), str(item.connection.dst_ip)}
            if not self._drop_duplicate(path, places, now):
                self._timeouts.setdefault(path, []).append((now, places))
        return changed

    def _drop_duplicate(self, path: str, places: set, now: float) -> bool:
        """Remove the counter-only record of a prompt that just timed out."""
        recent = self._recent_unasked.get(path, [])
        for item in reversed(recent):
            at, key = item
            entry = self._entries.get(key)
            if entry is None or now - at > _PAIR_SECONDS:
                continue
            if entry.destination and entry.destination not in places:
                continue
            recent.remove(item)
            entry.count -= 1
            if entry.count <= 0:
                del self._entries[key]
            return True
        return False
