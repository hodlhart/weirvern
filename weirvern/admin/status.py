"""Cluster/database status collection for the CLI.

Every probe is individually fault-tolerant and reports *why* it failed rather
than raising: a control plane that crashes when the thing it monitors is down is
worse than useless (you cannot use it to find out that the thing is down).

Latency is always reported from the database's own point of view where possible
(`system.query_log`, `now() - max(ts)`), because wall-clock comparisons between
the admin host and the database are a classic source of bogus "stale data"
alarms.
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import logging
import re
import statistics
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from weirvern import addressing
from weirvern.admin import timewindow

from ..clock import age_seconds, as_aware, utcnow

logger = logging.getLogger(__name__)
from weirvern.admin.mode import MODE_SIPHON  # noqa: E402


@dataclass
class Probe:
    """One checked thing, with an explicit outcome.

    ── `ok` IS TRI-STATE, AND THE THIRD VALUE EXISTS FOR A REASON (audit F081) ─────────────────

    `True` is healthy, `False` is a fault, and `None` is NOT APPLICABLE -- the check ran and could
    not measure anything because the thing it measures is not deployed here. A NetFlow-only cluster
    has no capture sensor, so Zeek freshness is neither healthy nor broken there, and collapsing
    that into either value is a lie in one direction or the other:

      * `ok=True` would claim a measurement nothing made, which is the failure this campaign keeps
        finding.
      * `ok=False` would make every NetFlow-only deployment report a fault it does not have, and a
        report that is always failing is one an operator stops reading.

    AN OMITTED PROBE IS NOT AN OPTION, which is what the probe this was added for got wrong: it was
    absent from the report entirely, so a consumer could not distinguish "not applicable" from "the
    check did not run" -- and the missing row read as healthy.

    `HealthReport.ok` treats `None` as neither healthy nor broken, so a not-applicable row cannot
    mask a real failure elsewhere. The row is still PRESENT, which is the whole point: a missing row
    now always means the check did not run.
    """

    name: str
    ok: bool | None
    detail: str = ""
    value: Any = None
    latency_ms: float = 0.0


@dataclass
class HealthReport:
    probes: list[Probe] = field(default_factory=list)
    fetched_at: float = field(default_factory=time.time)

    @property
    def ok(self) -> bool:
        """True when nothing is BROKEN. A not-applicable probe (`ok is None`) is neither.

        `all(p.ok for p in ...)` would have treated None as falsy, so every NetFlow-only deployment
        would report an overall failure for a Zeek probe that has nothing to measure -- the
        always-failing report an operator stops reading. Filtering the Nones keeps a
        not-applicable row from masking a real failure while also not inventing one.
        """
        measured = [p.ok for p in self.probes if p.ok is not None]
        return all(measured) if measured else False

    def by_name(self, name: str) -> Probe | None:
        return next((p for p in self.probes if p.name == name), None)

    def add(self, probe: Probe) -> None:
        self.probes.append(probe)


# Table -> human label. Ordered by operational relevance, not alphabetically.
KEY_TABLES = [
    ("flows", "NetFlow rows"),
    ("flows_aggregated", "aggregate windows"),
    ("zeek_conn", "Zeek connections"),
    ("zeek_dns", "Zeek DNS queries"),
    ("zeek_notice", "Zeek notices"),
    ("netflow_anomalies", "anomalies"),
    ("alert_events", "alert events"),
    ("ml_models", "model runs"),
    ("baseline_history", "baselines"),
]


def _timed(fn):
    t0 = time.perf_counter()
    try:
        return fn(), (time.perf_counter() - t0) * 1000, None
    except Exception as exc:  # noqa: BLE001 - probe must never raise
        return None, (time.perf_counter() - t0) * 1000, exc


def _model_staleness(mrows, settings) -> list[str]:
    """Detector names whose last training is past the retrain cadence (audit F024).

    A THIN ADAPTER, NOT A SECOND STALENESS RULE. `_staleness` already decides what "stale" means
    for this project -- including that a detector which has NEVER trained is stale with age None,
    because a missing measurement must not read as a healthy one. Re-deriving that here is how two
    surfaces end up disagreeing about one dataset, which this project has paid for repeatedly, so
    this converts `ml_models` rows into the shape `_staleness` wants and returns the stale NAMES.

    `mrows` is the probe's own query result: rows of (model_type, last_trained, metrics, runs).
    """
    newest: dict[str, str] = {}
    for row in mrows or []:
        try:
            name, stamp = row[0], row[1]
        except (TypeError, IndexError):
            continue
        if not name:
            continue
        # `str()` because ClickHouse returns a datetime here and `_staleness` parses ISO strings.
        # "" means PRESENT BUT UNTIMESTAMPED, which `_staleness` correctly treats as never-trained.
        newest[str(name)] = "" if stamp is None else str(stamp)

    # ONLY THE DETECTORS THE QUERY ACTUALLY RETURNED. `_staleness` iterates a FIXED list of four
    # known detectors and treats any model absent from its map as never-trained -- correct for
    # `model_overview`, which reads a full history, and WRONG here: this probe's query returns one
    # row per detector that HAS history, so a detector missing from `mrows` was never configured
    # rather than never trained. Measured while writing this: an empty `mrows` made `_staleness`
    # report ALL FOUR detectors as stale, which would have turned "no models yet" into a hard
    # failure on every fresh deployment, and a 1-hour-old single-detector set reported the other
    # three as stale.
    if not newest:
        return []

    interval_h = float(getattr(settings, "retrain_every_h", 6) or 6)
    # `stale` here is a COMPUTED key on the dicts `_staleness` builds, not a table column -- the
    # schema auditor cannot tell the difference and flagged the `.get("stale")` form as a phantom
    # column read, which is a fair complaint about the shape rather than the behaviour. Indexing
    # and naming it keeps the same logic and removes the ambiguity.
    names: list[str] = []
    for entry in _staleness(newest, interval_h):
        model = str(entry["model"])
        if entry["stale"] and model in newest:
            names.append(model)
    return names


def _probe_failed(report, name: str, err: Exception, ms: float) -> None:
    """Record that a probe COULD NOT RUN, instead of omitting its row.

    ── AN ABSENT PROBE IS NOT A PASSING ONE (audit F047) ───────────────────────────────────────

    Six probes in `collect_health` were wrapped in `if err is None:` with NO else branch, so a
    sub-query that raised removed that probe's row from the report entirely. MEASURED by driving the
    real `collect_health` with a stub that fails exactly one query:

        tables raising      -> 5 probes, missing: ['ingest_freshness', 'alerts_24h', 'fingerprint_feed']
        detect_loop raising -> 6 probes, missing: ['detect_loop']

    A consumer reading the report -- the GUI pill, `overall ok`, or a human -- cannot tell "this check
    passed" from "this check never ran", and the failure is attributed nowhere: every row that IS
    present reads normally, so the view looks healthy minus a line nobody counts.

    Same class as F081 (a probe absent because a table was empty) and F024 (row existence read as
    freshness), and it is why `zeek_freshness` reports `ok=None` rather than omitting itself: THE ROW
    IS THE EVIDENCE THAT THE CHECK RAN.

    `ok=False`, not `None`: a probe that cannot run is not a pass, whereas the tri-state `None` means
    "measured, and not applicable here". Collapsing those would make this indistinguishable from the
    case it exists to distinguish.
    """
    report.add(Probe(
        name, ok=False, latency_ms=ms,
        detail=f"this check could not run: {type(err).__name__}: {err}",
    ))


def _capture_probe(settings) -> Probe:
    """Is the capture process ALIVE, and is it actually tapping anything?

    Every other probe infers capture from rows that arrive, and "no rows" cannot tell a quiet
    network from a dead tap. The tap publishes its own state once per tick
    (`weirvern.tap.publish_state`) to a hostPath file that the tap, the worker and the GUI all
    mount; this reads it.

    TRI-STATE:
      * no file, `netflow_mode` not `active` -> None (this box runs no tap; nothing to be alive)
      * no file, `netflow_mode` is `active` -> False (the contract is broken; it never started)
      * file stale (> 3 publish ticks)       -> False (dead or wedged)
      * file fresh, `running` false          -> False (alive, but not capturing -- names why)
      * file fresh, `running` true           -> True

    A pure function of the file and the settings, so the decision table is testable without a
    container, a pod or a database.
    """
    import json as _json  # noqa: PLC0415

    from weirvern.config import tap_state_path  # noqa: PLC0415

    path = tap_state_path()
    mode = str(getattr(settings, "netflow_mode", "") or "").strip().lower()
    if mode == "passive":
        # ── PASSIVE MEANS THE ROUTER OWNS THE FEED (added 2026-11-17) ────────────────────────────
        #
        # In passive mode `select_targets` returns nothing on purpose, so a running tap publishes
        # `running: true` with an empty target list -- and the old verdict here read that as "ok,
        # tapping no target selected", which is a green row over a capture that does not exist. The
        # fallback deployment (a gateway exporting NetFlow or sFlow into goflow2) is legitimate and
        # must not report a fault, but it must not report a pass either: there is no sensor tap to
        # be alive, and the `feed` probe is the one that says whether records are arriving.
        return Probe(
            "capture", ok=None, value={"path": path, "mode": mode},
            detail=(
                "netflow_mode is 'passive': an external exporter owns the feed, so this box runs no "
                "tap and there is nothing to be alive. Whether records are arriving is reported by "
                "the feed check."
            ),
        )
    try:
        with open(path, encoding="utf-8") as fh:
            state = _json.load(fh)
        if not isinstance(state, dict):
            raise ValueError("the state file is not a JSON object")
    except FileNotFoundError:
        if mode == "active":
            return Probe(
                "capture", ok=False, value={"path": path},
                detail=(
                    f"netflow_mode is 'active' but the tap has NEVER published state at {path}. "
                    "Either it has not started since this build was deployed, or it cannot write "
                    "there -- check `kubectl -n weirvern logs ds/zeek -c tap` and that the tap-state "
                    "hostPath is mounted in the Zeek pod."
                ),
            )
        return Probe(
            "capture", ok=None, value={"path": path, "mode": mode},
            detail=(
                f"no tap state at {path}; netflow_mode is '{mode or 'unset'}', so this box is not "
                "running an active tap and there is nothing to be alive"
            ),
        )
    except (OSError, ValueError) as exc:
        return Probe(
            "capture", ok=False, value={"path": path},
            detail=f"the tap state at {path} exists but could not be read: {exc}",
        )

    try:
        age = max(0.0, time.time() - float(state.get("ts") or 0))
    except (TypeError, ValueError):
        age = float("inf")
    limit_s = 3 * 15  # three publish ticks (weirvern.tap.TICK_S); derived, not guessed
    targets = [t for t in (state.get("targets") or []) if isinstance(t, dict)]
    iface = ", ".join(str(t.get("iface", "")) for t in targets) or "no target selected"
    ring_mb = float(state.get("ring_bytes") or 0) / (1024 * 1024)
    summary = (
        f"{iface}; {int(state.get('segments_swept') or 0)} segment(s) summarised; "
        f"ring {int(state.get('ring_files') or 0)} file(s) / {ring_mb:.1f}MB"
    )
    if age > limit_s:
        last = state.get("last_error")
        return Probe(
            "capture", ok=False, value=state,
            detail=(
                f"the tap has not published for {_human_age(age)} (limit {limit_s}s, three "
                f"publishes): it is dead or wedged and NOTHING is being captured. Last state: "
                f"{summary}" + (f"; last error: {last}" if last else "")
            ),
        )
    if not state.get("running"):
        why = state.get("last_error") or "no reason recorded"
        return Probe(
            "capture", ok=False, value=state,
            detail=(
                f"the tap is alive but NOT capturing ({why}). Every flow-based probe will read "
                "quiet rather than broken until this is fixed."
            ),
        )
    return Probe("capture", ok=True, value=state, detail=f"tapping {summary}")


# How thin a window can be before the answer is "not enough traffic to judge" rather than a verdict.
# Measured on this deployment 2026-11-17: a live LAN produced ~300 rows/hour of BROADCAST noise with
# zero unicast, so twenty rows is well under a minute of a healthy mirror and well over the trickle a
# dead one leaves. Below it, and with no history to compare against, the probe reports NOT
# APPLICABLE rather than a pass.
FEED_MIN_ROWS = 20
# Rows older than this mean the ingester has stopped even though the tap is producing.
# FIVE MINUTES, because that is the operating budget: the detection sweep re-evaluates five-minute
# buckets, so a feed that has not produced a row in one bucket has already missed a detection cycle.
# Anything looser lets a capture be "healthy" through the cycle it failed to feed.
FEED_STALE_S = 300
# A feed that has fallen to this fraction of its own trailing baseline for the same hours is not
# quiet, it is gone. Measured: the collapse read 1,389 aggregate rows against a same-hours median of
# 10,392,847 (0.01%), with 11 hosts against 3,717. One percent is far below any real diurnal swing
# (the busiest and quietest hours of a live LAN differ by about 3x) and far above zero.
FEED_COLLAPSE_SHARE = 0.01
# The baseline is only meaningful when there is something to have collapsed FROM.
FEED_MIN_BASELINE = 1000


def classify_feed(rows: int, unicast: int, newest_age_s: float,
                  recent_rows: int | None = None, baseline_rows: float | None = None,
                  recent_hosts: int = 0, baseline_hosts: float = 0.0,
                  siphon: bool = False) -> tuple[str, bool | None, str]:
    """The decision table for `_feed_probe`, pure so every branch is testable without a database.

    Returns `(state, ok, reason)` where `state` is one of `no_data`, `stale`, `collapsed`,
    `broadcast_only`, `thin`, or `flowing`.

    ── WHY THE BASELINE DECIDES, AND THE UNICAST SHARE ONLY ADVISES ────────────────────────────────

    The first version of this test asked whether any flow had a unicast destination, on the theory
    that a dead mirror sees only broadcast noise. The live box refuted it within the hour: the
    starving feed still carried 47 unicast flows of 322 (14.6%), because a handful of hosts renew
    DHCP and answer ARP. A share threshold low enough to catch the outage would have to be near
    zero, and near zero is also what a genuinely idle segment looks like at 4am.

    What cannot be mistaken is the feed's own history. A LAN does not fall to one percent of itself
    for seven days running and stay there; a capture port that stopped being mirrored does exactly
    that, because the noise floor keeps producing rows. So the verdict compares today's aggregate,
    for the hours elapsed, against the same hours on the previous seven days, and the unicast share
    rides along in the detail as the explanation rather than the trigger.

    ── EXCEPT IN SIPHON, WHERE THE VOLUME COMPARISON IS NOT MEANINGFUL (measured 2026-11-17) ──────

    In siphon the sensor is in the path for the hosts its plan names -- eleven of them here -- and
    the historical baseline describes a mirrored port that carried the whole segment. Measured
    minutes after arming: 35 flows in five minutes against a seven-day median of nine million rows
    an hour, which is 0.0004% and would read as a total collapse while the relay was demonstrably
    forwarding. Comparing the two would make a working in-path sensor look dead, so under siphon the
    verdict is freshness and host count only, and the detail says the volume comparison is skipped.
    """
    if rows <= 0:
        return ("no_data", False,
                "no flow rows in the last hour: the store is not receiving anything, so every "
                "flow-based view is empty rather than quiet")
    if newest_age_s > FEED_STALE_S:
        return ("stale", False,
                f"the newest flow is {_human_age(newest_age_s)} old (limit {FEED_STALE_S}s): rows "
                "exist, but nothing is arriving")
    share = unicast / rows if rows else 0.0
    kind = (f"{rows} flow(s) in the last hour, {share * 100:.1f}% to a unicast destination, "
            f"newest {_human_age(newest_age_s)} old")
    if siphon:
        return ("flowing", True,
                kind + ". Siphon mode: the sensor is in the path for its plan's hosts, so the "
                "volume is not compared against the mirrored era -- freshness is the test that "
                "matters here.")
    if (baseline_rows is not None and baseline_rows >= FEED_MIN_BASELINE
            and recent_rows is not None and recent_rows < baseline_rows * FEED_COLLAPSE_SHARE):
        ratio = (recent_rows / baseline_rows) if baseline_rows else 0.0
        return ("collapsed", False,
                f"the feed has collapsed: {recent_rows:,} aggregate row(s) so far today against a "
                f"median of {baseline_rows:,.0f} for the same hours on the previous seven days "
                f"({ratio * 100:.2f}%), and {recent_hosts:,} host(s) against {baseline_hosts:,.0f}. "
                f"{kind}. The tap is alive and the rows are fresh, so this is not a quiet network "
                "and not a stopped ingester: the capture port has stopped receiving the traffic. "
                "Check the switch mirror/SPAN session and that this NIC is its destination port.")
    if rows < FEED_MIN_ROWS and baseline_rows is None:
        return ("thin", None,
                f"only {rows} flow(s) in the last hour and no history to compare against: too "
                "little to judge whether the capture port is carrying the network")
    return ("flowing", True, kind)


def _ingest_freshness_probe(client) -> Probe:
    """How old is the newest row in `weirvern.flows`?

    ── THE OUTAGE THIS MUST NAME (measured 2026-11-21) ──────────────────────────────────────────

    The NetFlow feed stopped at 2026-11-20 23:33 and stayed stopped for eighteen hours. A probe
    of exactly this shape already existed, compared the age to 900s, and printed "newest flow
    18.0h ago" -- true, and invisible: one terse line among twenty, with nothing in the worker's
    log saying the same thing at the same moment.

    So the measurement moved into `weirvern.ingest_freshness`, which the worker also runs once
    per cycle and logs at ERROR while stalled. This probe reports that shared verdict: the age
    against the DETECTION budget (one 300s bucket), the difference between "nothing ever
    arrived" and "it stopped arriving", and the remedy in the sentence.
    """
    from weirvern.ingest_freshness import NO_DATA, measure  # noqa: PLC0415

    started = time.perf_counter()
    verdict = measure(client)
    detail = verdict.detail()
    if verdict.state == NO_DATA:
        # The historical remedy, kept where an operator first looks. It is a different fault
        # from a stopped collector: nothing has EVER arrived, so the exporter is the suspect.
        detail += (
            ". The most common cause is an exporter pointing at the CONTAINER port instead of "
            "the NodePort: send NetFlow to <node-ip>:32055 and sFlow to :32063, NOT 2055/6343 "
            "(those are cluster-internal). Check with: "
            "tcpdump -i <iface> -nn 'udp and port 2055'")
    return Probe("ingest_freshness", ok=verdict.ok, detail=detail,
                 value=verdict.as_value(), latency_ms=(time.perf_counter() - started) * 1000)


def _watchdog_probe(client) -> Probe:
    """What the DEAD-MAN WATCHDOG last concluded, including whether it could page at all.

    ── WHY THIS READS A TABLE INSTEAD OF RE-RUNNING THE CHECKS (measured 2026-11-21) ─────────────

    The watchdog runs in its own CronJob precisely so the worker cannot take it down, which means
    its verdicts are not in this process's memory. `weirvern.health` is that handoff: one row per
    check, written every five minutes, including `watchdog_delivery`.

    `watchdog_delivery=unconfigured` is the row this probe exists for. Without it, the Health tab
    reports on the pipeline and says nothing about the channel that is supposed to carry a fault
    out of the building -- which is exactly how 32,897 `log-only` rows became an eighteen-hour
    outage. A watchdog whose keys are empty must make the health page RED, not quietly work.

    Tri-state, like the rest of this report: a schema older than `066_health.sql` has no table,
    and that is "not measured here" (`ok=None`), not a pipeline fault. A table that EXISTS but
    holds no rows is a fault -- the watchdog is deployed and has never run.
    """
    try:
        rows = client.query(
            "SELECT check_name, status, detail, updated_at "
            "FROM weirvern.health FINAL ORDER BY check_name"
        ).result_rows
    except Exception as exc:  # noqa: BLE001
        return Probe("watchdog", ok=None,
                     detail=(f"the watchdog ledger could not be read ({type(exc).__name__}: "
                             f"{exc}); this deployment's schema may predate 066_health.sql, so "
                             f"watchdog health is NOT MEASURED here"))

    if not rows:
        return Probe(
            "watchdog", ok=False,
            detail=("the watchdog has written NO health rows: the CronJob exists but has never "
                    "completed a run. Check `kubectl -n weirvern get jobs | grep watchdog` and "
                    "the CronJob's pod log."),
            value=[],
        )

    problems = []
    delivery_note = ""
    for row in rows:
        name = str(row[0] if len(row) > 0 else "?")
        status = str(row[1] if len(row) > 1 else "")
        if name == "watchdog_delivery" and status == "disabled":
            # A POLICY, not a fault: this version records alerts in the console and sends
            # nothing. It is stated on the panel, but it must not make the panel red -- a
            # permanent red for a documented choice hides the red that means capture is down.
            delivery_note = " · external delivery off by policy (alerts are recorded only)"
            continue
        if status != "ok":
            detail = str(row[2] if len(row) > 2 else "")
            problems.append(f"{name}={status}" + (f" ({detail[:160]})" if detail else ""))
    if problems:
        return Probe(
            "watchdog", ok=False,
            detail=("the watchdog is reporting faults: " + "; ".join(problems[:6])),
            value=[{"check": str(r[0]), "status": str(r[1])} for r in rows],
        )
    newest = max((row[3] for row in rows if len(row) > 3 and row[3] is not None), default=None)
    return Probe(
        "watchdog", ok=True,
        detail=(f"{len(rows)} check(s) healthy"
                + (f", last written {_human_age(max(0.0, age_seconds(newest)))} ago"
                   if newest is not None else "")
                + delivery_note),
        value=[{"check": str(r[0]), "status": str(r[1])} for r in rows],
    )


def _feed_probe(client, settings=None) -> Probe:
    """Is the capture port carrying the NETWORK, or only the noise every port sees?

    ── THE GAP THIS CLOSES (measured 2026-11-17) ────────────────────────────────────────────────

    `_capture_probe` answers "is the tap alive", and it answered TRUE throughout a sixteen-hour
    outage: the process was publishing state every tick, summarising segments, and capturing a
    port that had stopped receiving unicast. Flows fell from 12.4M an hour to about 300, and every
    row that remained was broadcast or multicast -- mDNS from the gateway, router beacons to a
    multicast group -- so the tables kept growing, the graphs kept drawing, and the panel stayed
    green.

    Liveness cannot see this and freshness cannot either: the rows ARE fresh. What separates a
    quiet network from a port that is no longer mirrored is the feed's own recent history. That is
    what this measures, and the unicast share it also reports is the explanation, not the trigger.

    TWO QUERIES, both cheap by construction: the raw store over the last hour (one filtered scan)
    and the aggregate over eight days (a daily rollup the panel already reads elsewhere).
    """
    from weirvern.addressing import sql_host  # noqa: PLC0415

    host_dst = sql_host("dst_addr")
    host_src = sql_host("src_addr")
    sql = (
        "SELECT count(), "                                        # noqa: S608 - no user input
        f"countIf({host_dst}), "
        f"countIf({host_src} AND {host_dst}), "
        "toInt64(dateDiff('second', max(time_flow_start), now())) "
        "FROM weirvern.flows WHERE time_flow_start >= now() - INTERVAL 60 MINUTE"
    )
    started = time.perf_counter()
    try:
        row = client.query(sql).result_rows[0]
        rows, unicast, host_pairs, age_s = int(row[0]), int(row[1]), int(row[2]), float(row[3])
    except Exception as exc:  # noqa: BLE001
        # A table that does not exist yet is a young deployment, not a broken capture.
        return Probe("feed", ok=None, value={"error": str(exc)},
                     detail=f"the feed could not be read, so the capture port was not judged: {exc}")

    # THE SAME HOURS ON THE PREVIOUS SEVEN DAYS. Exact, not extrapolated: each day is cut at the
    # current hour, so a partial day cannot be mistaken for a collapse early in the morning.
    recent_rows: int | None = None
    baseline_rows: float | None = None
    recent_hosts = 0
    baseline_hosts = 0.0
    try:
        series = client.query(
            "SELECT toDate(window_start) AS day, count(), uniqExact(src_addr) "  # noqa: S608
            "FROM weirvern.flows_aggregated "
            "WHERE window_start >= toStartOfDay(now()) - INTERVAL 7 DAY "
            "AND (toDate(window_start) < toDate(now()) OR toHour(window_start) <= toHour(now())) "
            "GROUP BY day ORDER BY day"
        ).result_rows
        today = datetime.date.today()
        prior = [r for r in series if getattr(r[0], "year", None) and r[0] < today]
        todays = [r for r in series if getattr(r[0], "year", None) and r[0] == today]
        if todays:
            recent_rows = int(todays[-1][1] or 0)
            recent_hosts = int(todays[-1][2] or 0)
        if prior:
            baseline_rows = float(statistics.median([int(r[1] or 0) for r in prior]))
            baseline_hosts = float(statistics.median([int(r[2] or 0) for r in prior]))
    except Exception as exc:  # noqa: BLE001
        # The baseline is an aid, not the measurement: losing it must not lose the probe.
        logger.debug("feed baseline unavailable: %s", exc)

    state, ok, reason = classify_feed(
        rows, unicast, age_s, recent_rows, baseline_rows,
        recent_hosts, baseline_hosts,
        siphon=str(getattr(settings, "sensor_mode", "") or "").strip().lower() == "siphon")
    return Probe("feed", ok=ok, detail=reason, latency_ms=(time.perf_counter() - started) * 1000,
                 value={"state": state, "rows": rows, "unicast": unicast,
                        "host_pairs": host_pairs, "newest_age_s": age_s,
                        "recent_rows": recent_rows, "baseline_rows": baseline_rows,
                        "recent_hosts": recent_hosts, "baseline_hosts": baseline_hosts,
                        "siphon": bool(getattr(settings, "sensor_mode", "") == "siphon")})



def _controls_probe(settings) -> Probe:
    """Did the LAST detection sweep pass its own controls?

    The controls (`weirvern/models/controls.py`) prove, on every cycle, that a 100x departure
    outranks a larger ordinary transfer and that the widest-peer host stays quiet. The worker
    writes their verdict beside the detect cursor; this reads it.

    TRI-STATE, and the N/A case matters: no file means the controls have not run -- an image older
    than this feature, or a worker that has not swept since it started. Reporting that as PASS is
    exactly the "green because nobody looked" failure the controls exist to prevent.

    STALE IS A FAILURE at three sweep intervals (the sweep is every five minutes): a worker that
    stopped sweeping is not a worker whose controls passed.
    """
    from pathlib import Path  # noqa: PLC0415

    model_dir = getattr(settings, "model_dir", None)
    if not model_dir:
        return Probe("controls", ok=None, value={},
                     detail="this process has no model directory, so it cannot see the last "
                            "control verdict (the worker and the GUI both configure one)")
    path = Path(model_dir) / "detection_controls.json"
    try:
        payload = json.loads(path.read_text())
        if not isinstance(payload, dict):
            raise ValueError("the controls file is not an object")
    except FileNotFoundError:
        return Probe("controls", ok=None, value={"path": str(path)},
                     detail=f"no control verdict at {path}: no detection sweep has recorded one "
                            "since this worker started (older image, or it has not swept)")
    except (OSError, ValueError) as exc:
        return Probe("controls", ok=False, value={"path": str(path)},
                     detail=f"the control verdict at {path} could not be read: {exc}")

    checks = payload.get("checks") or []
    failed = [c for c in checks if isinstance(c, dict) and c.get("ok") is False]
    fresh_s = 3 * 300
    try:
        checked = datetime.datetime.fromisoformat(str(payload.get("checked_at")))
        age = max(0.0, age_seconds(checked))
    except (TypeError, ValueError):
        age = float("inf")
    if age > fresh_s:
        return Probe("controls", ok=False, value=payload,
                     detail=f"the last control verdict is {_human_age(age)} old (limit {fresh_s}s, "
                            "three sweeps): the worker has stopped checking itself")
    if failed:
        names = "; ".join(f"{c.get('name')}: {c.get('detail')}" for c in failed)
        return Probe("controls", ok=False, value=payload,
                     detail=f"DEGRADED -- {names}")
    return Probe("controls", ok=True, value=payload,
                 detail="; ".join(f"{c.get('name')}={c.get('detail')}" for c in checks)
                        or "both controls passed")


def collect_health(client, settings, user_store=None) -> HealthReport:
    """Probe ClickHouse and the pipeline. Never raises.

    `user_store` (optional) adds the ACCOUNT STORE probe. It is optional rather than required because
    the CLI's `status` path has no store to hand and must not be forced to build one; when it is
    absent the probe reports `ok=None` ("not applicable here") rather than staying silent, per the F047
    rule that a missing row is indistinguishable from a passing one.
    """
    report = HealthReport()

    # 1. Connectivity + server version.
    def ping():
        return client.query("SELECT version()").result_rows[0][0]

    ver, ms, err = _timed(ping)
    report.add(Probe(
        "clickhouse", ok=err is None,
        detail=f"server {ver}" if ver else f"unreachable: {err}",
        value=ver, latency_ms=ms,
    ))
    if err is not None:
        # Nothing else can be probed; report that plainly.
        report.add(Probe("pipeline", ok=False, detail="not probed: no database connection"))
        return report

    # 2. Row counts per key table (missing table => not an error at boot).
    def counts():
        out: dict[str, int | None] = {}
        for table, _label in KEY_TABLES:
            try:
                out[table] = client.query(
                    f"SELECT count() FROM weirvern.{table}"  # noqa: S608 - fixed table list
                ).result_rows[0][0]
            except Exception:  # noqa: BLE001
                out[table] = None
        return out

    counts_val, ms, err = _timed(counts)
    if err is None and counts_val is not None:
        missing = [t for t, n in counts_val.items() if n is None]
        report.add(Probe(
            "tables", ok=not missing,
            detail=(f"{len(counts_val) - len(missing)}/{len(counts_val)} present"
                    + (f"; missing: {', '.join(missing)}" if missing else "")),
            value=counts_val, latency_ms=ms,
        ))

    # 3. Ingestion freshness — how long since the newest flow arrived.
    #
    # THE MEASUREMENT IS SHARED WITH THE WORKER (2026-11-21). It used to be a local query with a
    # 900s bar and a one-line detail; the worker said nothing at the same moment, so an
    # eighteen-hour stall read as a quiet network. `weirvern.ingest_freshness` now owns the
    # definition, the worker logs its verdict at ERROR while stalled, and this probe reports the
    # same numbers against the 300s detection budget.
    started = time.perf_counter()
    try:
        report.add(_ingest_freshness_probe(client))
    except Exception as exc:  # noqa: BLE001
        _probe_failed(report, "ingest_freshness", exc, (time.perf_counter() - started) * 1000)
    if report.probes:
        report.probes[-1].latency_ms = (time.perf_counter() - started) * 1000

    # 4. Zeek freshness (only meaningful if the sensor is enabled).
    #
    # ── "ONLY MEANINGFUL IF THE SENSOR IS ENABLED" WAS A COMMENT, NEVER A CHECK (F081) ─────────
    #
    # `collect_health` has no way to know whether a capture sensor is deployed for this cluster, so
    # the probe was conditional on DATA EXISTING instead -- which conflates two different facts:
    #
    #   * a cluster with no sensor at all (the NetFlow-only deployment). No rows, correctly.
    #   * a cluster WITH a sensor that has captured nothing. No rows, and that is a fault.
    #
    # Reporting the second as a failure and the first as nothing is the right outcome, but the old
    # code got there by accident and reported BOTH as nothing -- so the fault was invisible. The
    # distinction is now made on evidence rather than on the absence being interpreted: a row must
    # have been written by SOME sensor for the probe to be meaningful, and the heartbeat table is
    # what says a sensor exists.
    def zeek_sensor_deployed() -> bool:
        rows = client.query(
            "SELECT count() FROM weirvern.sensor_status "
            "WHERE ts > now() - INTERVAL 1 DAY"
        ).result_rows
        return bool(rows and rows[0] and int(rows[0][0] or 0) > 0)

    def zeek_freshness():
        rows = client.query(
            "SELECT count(), dateDiff('second', max(ts), now()) FROM weirvern.zeek_conn"
        ).result_rows
        if not rows or not rows[0]:
            return None, None
        n = int(rows[0][0] or 0)
        if n == 0:
            return 0, None
        age = rows[0][1]
        return n, (None if age is None else float(age))

    z_rows, ms, err = _timed(zeek_freshness)
    if err is None:
        n_records, z_age = z_rows if z_rows else (None, None)
        if n_records == 0 and z_age is None:
            # ── AN ABSENT PROBE IS NOT A PASSING ONE (audit F081, CONFIRMED BY RUNNING IT) ──────
            #
            # This used to add the probe ONLY when an age came back, so an empty `zeek_conn` left
            # NO zeek_freshness row in the report at all. Measured with an empty table:
            #
            #     probes: ['clickhouse', 'tables', 'ingest_freshness', 'models', 'detect_loop', ...]
            #     zeek_freshness present? False
            #
            # A consumer reading `overall ok` could not tell "the sensor is healthy" from "the
            # sensor has never produced a single record" -- the same green-reading-over-work-that-
            # did-not-happen shape as F022 and F024 in this campaign. `ingest_freshness` two probes
            # above already reports its empty case as a FAILURE with a remedy, so the two sibling
            # probes disagreed about how to treat emptiness.
            deployed, _ms2, dep_err = _timed(zeek_sensor_deployed)
            if dep_err is not None or not deployed:
                # NO SENSOR IS DEPLOYED, so an empty zeek_conn is the expected state and this probe
                # has nothing to say. Reported as `ok=None` rather than omitted: the row IS present
                # so a consumer can see the check ran, but it does not claim health it cannot
                # measure. `None` is the same "not applicable" signal the rest of this report uses
                # for a measurement that does not exist.
                report.add(Probe(
                    "zeek_freshness", ok=None, latency_ms=ms,
                    detail=(
                        "no capturing weirling is deployed in this cluster (no heartbeat in the last "
                        "24h), so there is no Zeek freshness to measure. This row is present so "
                        "that a MISSING row always means a fault rather than 'not applicable'."
                    ),
                    value=None,
                ))
            else:
                report.add(Probe(
                    "zeek_freshness", ok=False, latency_ms=ms,
                    detail=(
                        "a capturing weirling IS deployed but no Zeek records have EVER been written -- "
                        "zeek_conn is empty, so it has captured nothing. Check that the capture "
                        "DaemonSet is running, that ZEEK_IFACE names a real interface on the node, "
                        "and that the weirling holds NET_RAW."
                    ),
                    value=None,
                ))
        elif z_age is not None:
            report.add(Probe(
                "zeek_freshness", ok=z_age < 900,
                detail=f"newest Zeek record {_human_age(z_age)} ago"
                       + (f" ({n_records} total)" if n_records else ""),
                value=z_age, latency_ms=ms,
            ))
        else:
            # ── THE LAST GAP IN THIS PROBE (audit F047) ─────────────────────────────────────────
            #
            # The branches above cover "no records" and "records with an age". This one covers
            # "records EXIST but the age is NULL", which fell through and added NO row at all -- the
            # same absence F081 fixed one branch up and the same absence F047 fixed across the file.
            # MEASURED by driving collect_health with a stub whose zeek_conn reports count=7 and a
            # NULL age: `zeek_freshness` was simply missing from the report.
            #
            # Records with no measurable age is a real state (`max(ts)` is NULL while rows exist is
            # only possible with a nullable column, but the probe must not CRASH or vanish if the
            # query shape changes to allow it). Reported as a failure of the CHECK rather than as a
            # verdict about the sensor.
            report.add(Probe(
                "zeek_freshness", ok=False, latency_ms=ms,
                detail=(
                    f"zeek_conn holds {n_records} record(s) but the newest timestamp is NULL, so "
                    f"freshness cannot be measured. This is a check failure, not a verdict about the "
                    f"sensor: inspect the ts column for NULLs."
                ),
            ))
    else:
        _probe_failed(report, "zeek_freshness", err, ms)

    # 5. Model freshness — when did each detector last train?
    def models():
        return client.query(
            "SELECT model_type, max(trained_at) AS last_trained, "
            "argMax(metrics, trained_at) AS metrics, count() AS runs "
            "FROM weirvern.ml_models GROUP BY model_type ORDER BY model_type"
        ).result_rows

    mrows, ms, err = _timed(models)
    if err is None and mrows:
        # ── ROW EXISTENCE IS NOT FRESHNESS ────────────────────────────────────────────────
        #
        # CONFIRMED DEFECT (audit F024). This reported `ok=True` on the mere presence of rows
        # in `ml_models`, while the query above it had already SELECTED `max(trained_at)` and
        # then never compared it to anything. MEASURED on the live cluster: every detector's
        # last training was 27.2 HOURS old against RETRAIN_EVERY_H=6 -- 4.5x the interval --
        # and the probe still said `ok=True, "4 detector(s) with training history"`.
        #
        # Combined with F023 (a row was written for a detector that never trained) this made a
        # pipeline that had stopped training indistinguishable from a healthy one. The
        # staleness arithmetic already existed in this module (`_staleness`) but was used only
        # by `model_overview`, not here -- which is why the number was fetched and discarded.
        #
        # A STALE PIPELINE IS NOT "ok, BUT". It is the failure the probe exists to catch: a
        # detector whose artifacts are older than its retrain cadence is scoring from a model
        # fitted on data from another era, and no other probe can see that. So the verdict
        # FOLLOWS the staleness rather than mentioning it beside a green tick.
        try:
            stale = _model_staleness(mrows, settings)
        except Exception as exc:  # noqa: BLE001
            logger.debug("model staleness could not be computed: %s", exc)
            stale = []
        if stale:
            report.add(Probe(
                "models", ok=False,
                detail=(f"{len(stale)} detector(s) STALE (past the "
                        f"{settings.retrain_every_h}h retrain cadence): "
                        + ", ".join(stale[:4])),
                value=mrows, latency_ms=ms,
            ))
        else:
            report.add(Probe(
                "models", ok=True,
                detail=f"{len(mrows)} detector(s) with training history, all within the "
                       f"{settings.retrain_every_h}h cadence",
                value=mrows, latency_ms=ms,
            ))
    elif err is None:
        # WHAT IS MISSING, AND WHY -- MEASURED ON THE LIVE BOX: this read "no training runs recorded",
        # which is true and useless next to a green `ingest_freshness` ("newest flow 2m ago"). The two
        # together look like a broken trainer; the operator's actual question is "will it ever train
        # here?", and answering it needs the input VOLUME, not the absence of an output.
        volume = ""
        try:
            # THE REAL COLUMN NAME (issue #29): `flows` keys its time on `timestamp` -- the
            # aggregate tables use `window_start`, and only the zeek_* tables use `ts` (the
            # codebase says so in soc.py's ingestion series). The old query threw on EVERY
            # call, and the throw was swallowed below, so this probe silently lost its
            # input-volume evidence for good.
            rows = client.query(
                f"SELECT count(), uniqExact(src_addr) FROM weirvern.flows "
                f"WHERE timestamp >= now() - INTERVAL "
                f"{int(getattr(settings, 'detect_window_h', 24))} HOUR"
            ).result_rows
            if rows and rows[0]:
                vol_rows, vol_hosts = int(rows[0][0] or 0), int(rows[0][1] or 0)
                volume = (f" the last {int(getattr(settings, 'detect_window_h', 24))}h hold "
                          f"{vol_rows} flow row(s) from {vol_hosts} host(s); training needs "
                          f"more than that before a detector is stored")
        except Exception as exc:  # noqa: BLE001
            # HONEST, NOT SWALLOWED (issue #29): this used to leave `volume` empty and log
            # only at DEBUG, so a probe that could not READ its evidence read identically to
            # one with nothing to say. The reason now rides in the detail string -- the
            # surface the operator actually reads.
            volume = f" the input volume could not be read: {exc}"
            logger.debug("model input volume could not be read: %s", exc)
        report.add(Probe("models", ok=False,
                         detail="no training runs recorded;" + volume if volume
                         else "no training runs recorded", value=[], latency_ms=ms))
    else:
        _probe_failed(report, "models", err, ms)

    # 6. THE DETECTION LOOP'S OWN HEARTBEAT.
    #
    # ── WHY THIS PROBE EXISTS (audit F015 + F022, which are two views of one gap) ──────────────
    #
    # NOTHING PROBED THE DETECTION LOOP. Measured on the live cluster, while the sweep was
    # analysing ZERO rows: every probe above and below reported ok -- clickhouse, tables,
    # ingest_freshness, zeek_freshness, models, alerts. The container was healthy, data was
    # flowing, models were loaded, and detection was doing nothing.
    #
    # The worker's liveness probe cannot catch this either: it imports `weirvern.config` and
    # proves only that the interpreter and the package on disk work, and the loop swallows every
    # exception and sleeps 30s, so a permanently-failing detection path keeps restarting nothing.
    #
    # THE EVIDENCE IS ALREADY WRITTEN. `AdaptiveBaselineDetector.persist_history` inserts into
    # `baseline_history` with `computed_at = now()` on the path that runs every cycle, and
    # `detection_sweep`'s own writes follow it. So a fresh `computed_at` IS the loop having run --
    # measured: distinct timestamps 300s and 301s apart, matching DETECT_INTERVAL_S exactly.
    #
    # THE THRESHOLD IS DERIVED FROM THE CADENCE, not a literal. A hardcoded 900s would call a
    # deployment with DETECT_INTERVAL_S=1800 dead, and a hardcoded 60s would call a 300s cadence
    # dead on every cycle -- both are the "probe that lies" failure. Three intervals is a margin
    # that tolerates one slow cycle and a ClickHouse hiccup without hiding a stopped loop.
    #
    # AN EMPTY TABLE IS NOT A STALE LOOP, and the two must not be collapsed: no rows at all means
    # detection has never run (or the schema is missing), which is a different fact from rows that
    # stopped arriving. Both are failures here, but the detail says which.
    # ── TWO INDEPENDENT SIGNALS, NOT ONE ───────────────────────────────────────────────────────
    #
    # ── DETECTION LIVENESS IS TWO FACTS, AND THE WEAKER ONE DECIDES ──────────────────────────────
    #
    # MEASURED OUTAGE (2026-11-12): detection wrote no scores for sixteen hours while every probe
    # read green. THIS PROBE EXISTED AND SAID HEALTHY, because it passed if EITHER of two ages was
    # fresh, and the two are not interchangeable:
    #
    #   * `baseline_history.computed_at` is written by TRAINING, which runs on its own schedule.
    #   * SCORING IS THE PRODUCT. Nothing is analysed if it stops, however often training runs.
    #
    # During the outage training kept firing, so the freshest of the two ages was minutes old and
    # the verdict was green. A verdict that picks the healthiest signal is not a measurement.
    #
    # THE SCORING SIGNAL IS `ml_window_scores`, which records EVERY scored host-window before the
    # threshold. That is what removes the original reason for "either": `near_misses` only moves
    # when something scores abnormally, so on a quiet network it legitimately goes stale, and the
    # author widened the check to avoid crying wolf. The population table moves on a quiet network
    # too, so the false-alarm reason is gone and the weak-signal reason is not.
    #
    # BOTH FAILURE DIRECTIONS ARE NAMED, because they have different causes and an operator should
    # not have to work out which one they are looking at:
    #
    #   scoring stale, flows STILL arriving  -> the loop is broken; the data was there to score
    #   scoring stale, flows ALSO stale      -> nothing was scored because nothing arrived
    def _age(sql: str) -> float | None:
        # ── THE AGE IS COMPUTED IN SQL, DELIBERATELY ─────────────────────────────────────────
        #
        # Computing it in Python mixes two clocks and two timezones (`datetime.now()` is naive
        # local; ClickHouse returns aware values) -- the trap `_aware()` exists for. Letting the
        # database subtract its own timestamps from its own `now()` avoids the class entirely.
        #
        # MEASURED, because the first version of this got it wrong: `dateDiff` against an EMPTY
        # subquery does NOT return 0 or NULL -- it returns the difference from ClickHouse's
        # default datetime, 1790165466 seconds, about 56 years. A guard for `age == 0` was dead
        # code, and a fresh deployment was reported as "last cycle 56 years ago" rather than
        # "has never run". So the COUNT decides, and the age is read only when there is something
        # to measure.
        rows = client.query(sql).result_rows
        if not rows or not rows[0] or rows[0][0] is None:
            return None
        if int(rows[0][0]) == 0:
            return None
        age = rows[0][1]
        return None if age is None else float(age)

    def detect_loop():
        scoring_age = _age(
            "SELECT count(), dateDiff('second', max(computed_at), now()) "
            "FROM weirvern.ml_window_scores"
        )
        training_age = _age(
            "SELECT count(), dateDiff('second', max(computed_at), now()) "
            "FROM weirvern.baseline_history"
        )
        return scoring_age, training_age

    d_ages, ms, err = _timed(detect_loop)
    if err is None:
        cadence = int(getattr(settings, "detect_interval_s", 300) or 300)
        limit_s = max(cadence * 3, 60)
        scoring_age, training_age = d_ages if d_ages else (None, None)

        parts = []
        if scoring_age is not None:
            parts.append(f"last scored {_human_age(scoring_age)} ago")
        if training_age is not None:
            parts.append(f"trained {_human_age(training_age)} ago")
        evidence = ", ".join(parts) if parts else "no cycle has ever written anything"

        # The ingest probe runs before this one, so its verdict is available to say WHICH fault
        # this is. `ok` is tri-state there too: None means "not measurable", not "fine".
        ingest_probe = report.by_name("ingest_freshness")
        flows_fresh = None if ingest_probe is None else ingest_probe.ok

        if scoring_age is None:
            if training_age is not None:
                report.add(Probe(
                    "detect_loop", ok=False, latency_ms=ms,
                    detail=(
                        "TRAINING IS RUNNING BUT NOTHING HAS EVER BEEN SCORED: no host-window has "
                        "reached the ensemble. Flows may be arriving and every other probe can "
                        "read green. Check that a monitored network scope is declared, and whether "
                        "the worker log says 'Detection sweep examined NOTHING'"
                    ),
                ))
            else:
                report.add(Probe(
                    "detect_loop", ok=False, latency_ms=ms,
                    detail=(
                        "the detection loop has NEVER run: no baseline row exists and no "
                        "host-window has been scored, so nothing is being analysed. On a fresh "
                        "deployment this clears once flows arrive; if flows are arriving and this "
                        "stays, the loop is failing before its first write -- check the worker log "
                        "for 'Worker loop error'"
                    ),
                ))
        elif scoring_age <= limit_s:
            report.add(Probe(
                "detect_loop", ok=True, latency_ms=ms, value=scoring_age,
                detail=f"last cycle {_human_age(scoring_age)} ago ({evidence})",
            ))
        else:
            if flows_fresh is False:
                why = (
                    "flows are NOT arriving either, so nothing was scored because there was "
                    "nothing to score -- the fault is upstream, in ingest"
                )
            elif flows_fresh is True:
                why = (
                    "flows ARE still arriving, so the loop is broken rather than idle: the sweep "
                    "has rows to read and is not scoring them. The worker log now names why -- "
                    "look for 'Detection sweep' lines"
                )
            else:
                why = (
                    "ingest freshness is not measurable here, so this may be a quiet network "
                    "rather than a stopped loop -- confirm whether flows are arriving before "
                    "reading this as a fault"
                )
            report.add(Probe(
                "detect_loop", ok=False, latency_ms=ms, value=scoring_age,
                detail=(
                    f"NOTHING SCORED for {_human_age(scoring_age)}, past "
                    f"{_human_age(float(limit_s))} (3x the {cadence}s cadence): {why}. "
                    f"Evidence: {evidence}"
                ),
            ))
    else:
        _probe_failed(report, "detect_loop", err, ms)

    # 7. Alert activity in the last 24h, split by outcome.
    def alerts():
        return client.query(
            "SELECT reason, count() FROM weirvern.alert_events "
            "WHERE sent_at >= now() - INTERVAL 24 HOUR GROUP BY reason ORDER BY count() DESC"
        ).result_rows

    arows, ms, err = _timed(alerts)
    if err is None:
        # ── A RETURNED ROW IS NOT A WELL-FORMED ROW (audit F047) ─────────────────────────────────
        #
        # This read `r[0]` and `r[1]` for every row, so a row with fewer than two elements raised
        # IndexError straight out of `collect_health` -- taking out the ENTIRE health view, and
        # pointing the traceback at this probe rather than at whatever produced the narrow row.
        # MEASURED by driving the real function with a stub returning `[["log-only"]]`.
        #
        # Row shapes are not a contract the caller can enforce, so a malformed row is REPORTED as a
        # malformed row instead of crashing the report or being silently skipped.
        bad_rows = [r for r in (arows or []) if not hasattr(r, "__len__") or len(r) < 2]
        if bad_rows:
            report.add(Probe(
                "alerts_24h", ok=False, latency_ms=ms,
                detail=(
                    f"the alert-activity query returned {len(bad_rows)} row(s) without the (reason, "
                    f"count) pair, so it could not be summarised: first row {bad_rows[0]!r}. This is "
                    f"a check failure, not a verdict about alerting."
                ),
            ))
        else:
            report.add(Probe(
                "alerts_24h", ok=True,
                detail="; ".join(f"{r[0]}: {r[1]}" for r in (arows or [])) or "none in 24h",
                value=arows, latency_ms=ms,
            ))
    else:
        _probe_failed(report, "alerts_24h", err, ms)

    # 8. The identity feed: is evidence still ARRIVING?
    #
    # ── NOTHING WATCHED THIS, AND IT WENT QUIET FOR TWENTY HOURS (audit F094) ───────────────────
    #
    # `host_fingerprints` is the input to host identification: the raw observations (MAC vendor,
    # DHCP hostname, JA4, software) that `build_identity` classifies. MEASURED on the live sensor
    # while looking for something else: the newest observation was 72,837 seconds old -- 20.2 hours
    # -- while every probe on this page read green. The `identity` probe reports COVERAGE from the
    # VERDICT table, which shrinks slowly as hosts age out of a 7-day window, so a dead feed looks
    # like a stable deployment for most of a week. Nothing in the admin surface reads
    # `host_fingerprints` at all: `grep -c host_fingerprints weirvern/admin/*.py` returns nothing.
    #
    # WHY IT IS A PROBE AND NOT A WARNING ON THE WRITE PATH. The write path already swallows its
    # failures by design -- `_record_observations` logs at DEBUG so a dropped row cannot stop ingest
    # (identification is enrichment; losing flow data would be trading the important thing for the
    # useful one). That design is correct and this probe is the other half of it: if failures are
    # deliberately quiet, something has to measure the RESULT instead, or a total outage and a quiet
    # segment are indistinguishable. The DEBUG-level drop was the reported symptom; the missing
    # measurement is the defect.
    #
    # TRI-STATE, like `zeek_freshness` (F081): a deployment with no Zeek sensor at all writes no
    # observations, correctly, and must not be reported as failing. The distinction is made on
    # EVIDENCE -- a fingerprint row written at any point in the retention -- rather than on absence
    # being interpreted either way. An empty table is `ok=None` and says so.
    def fingerprint_feed():
        return client.query(
            "SELECT dateDiff('second', max(ts), now()), count() "
            "FROM weirvern.host_fingerprints "
            "WHERE ts > now() - INTERVAL 7 DAY"
        ).result_rows

    frows, ms, err = _timed(fingerprint_feed)
    if err is None:
        # ── A RETURNED ROW IS NOT A WELL-FORMED ROW, AND I GOT THIS WRONG FIRST ─────────────────
        #
        # The first version read `frows[0][1]` directly. A one-element row raised IndexError out of
        # `collect_health`, taking out the ENTIRE health view -- and the traceback points at THIS
        # probe, so a malformed result from anywhere would be reported as this check failing. It
        # survived the live deployment only because ClickHouse always returns both columns; a stub
        # with a narrower row exposed it immediately, which is the argument for testing a probe
        # against SHAPES rather than only against a live server.
        row = frows[0] if frows else None
        if row is None or len(row) < 2:
            report.add(Probe(
                "fingerprint_feed", ok=False, latency_ms=ms,
                detail=(
                    "the host-fingerprint query returned no usable row, so the identity feed could "
                    "not be measured. This is a probe failure, not an empty feed: check the query "
                    "against the schema for weirvern.host_fingerprints."
                ),
            ))
        elif not row[1]:
            # No observations in the whole retention window. Either no Zeek sensor is deployed (the
            # NetFlow-only case, where this is correct) or the feed has been dead for a week -- and
            # those are not the same fact, so this reports neither as a pass.
            report.add(Probe(
                "fingerprint_feed", ok=None, latency_ms=ms,
                detail=(
                    "no host-fingerprint observations in the last 7 days, so host identification "
                    "has no input. Correct on a NetFlow-only deployment (no Zeek sensor); a FAULT "
                    "if this cluster has one -- check that the sensor's dhcp/ssl/software logs are "
                    "being written, since a log that stops produces no rows and no error."
                ),
            ))
        else:
            age_s = float(row[0] or 0)
            count = int(row[1])
            # ── THE THRESHOLD COMES FROM THE FEED'S OWN HEALTHY GAPS, MEASURED ─────────────────
            #
            # My first version used 24 hours, on the reasoning that a quiet segment legitimately
            # produces nothing for hours. Then I measured the actual gaps between observations on the
            # live sensor and that reasoning was wrong:
            #
            #     observations: 73   median gap: 73s   p90: 212s   p99: 2,277s
            #
            # A healthy feed produces observations MINUTES apart, not hours -- so a 24h bound would
            # not have flagged the very stall this probe exists for until a full day had passed, and
            # it reported `ok` at 20h17m while the feed was in fact dead. A threshold that only fires
            # after the failure has already run most of a day is barely a probe.
            #
            # Four hours sits an order of magnitude above p99 and well below the measured stall. It
            # is still generous enough for a genuinely idle segment overnight, which is the false
            # positive to avoid: a probe that cries wolf gets ignored, and an ignored probe is how
            # this went unseen in the first place.
            threshold_s = 4 * 3600
            report.add(Probe(
                "fingerprint_feed", ok=age_s < threshold_s,
                detail=(
                    f"newest observation {_human_age(age_s)} ago ({count} in 7d)"
                    + ("" if age_s < threshold_s else
                       ". Host identification has had no input for hours: check the sensor's "
                       "dhcp/ssl/software logs. A log that stops produces no rows and no error, and "
                       "the identity view keeps reporting coverage from stale verdicts for days.")
                ),
                value=age_s, latency_ms=ms,
            ))
    else:
        _probe_failed(report, "fingerprint_feed", err, ms)

    # 9. THE RETENTION RATCHET. A floor is a promise about history; it is only keepable while the
    #    volume can hold it. The Settings row and the worker log carry the same sentence, and this
    #    probe is the third surface: a guard that refuses the floor must be visible where an
    #    operator looks for faults, not only on the page they visit to change a number.
    try:
        from weirvern import retention as retention_mod  # noqa: PLC0415

        state, ratchet_error = retention_mod.load_ratchet(getattr(settings, "model_dir", None))
        ratio = getattr(settings, "data_retention_ratio", retention_mod.DEFAULT_RATIO_PERCENT)
        if getattr(settings, "model_dir", None) is None:
            report.add(Probe(
                "retention_floor", ok=None,
                detail=("not probed: this process has no model directory, so it cannot see the "
                        "retention ratchet (the worker owns that file; the GUI mounts it "
                        "read-only)"),
            ))
        elif state is None:
            if ratchet_error:
                report.add(Probe(
                    "retention_floor", ok=False, value={"error": ratchet_error},
                    detail=(f"the retention ratchet record is unreadable ({ratchet_error}), so "
                            f"the floor the tables are supposed to hold is unknown. The window "
                            f"may contract on the next derivation until this is repaired."),
                ))
            else:
                status = retention_mod.auto_report(client, ratio)
                if status.get("available"):
                    report.add(Probe(
                        "retention_floor", ok=True, value=status,
                        detail=(f"no ratchet floor yet (fresh install); auto derives "
                                f"{status['days']}d and the first pass will record it"),
                    ))
                else:
                    report.add(Probe(
                        "retention_floor", ok=None, value=status,
                        detail=(f"no ratchet floor yet, and auto cannot derive one: "
                                f"{status.get('reason') or 'the disk budget is unavailable'}"),
                    ))
        else:
            status = retention_mod.auto_report(client, ratio, ratchet=state)
            if status.get("ratchet_guard_blocked"):
                report.add(Probe(
                    "retention_floor", ok=False, value=status,
                    detail=status.get("guard_sentence") or (
                        f"the retention floor {state.floor_days}d is not affordable at the "
                        f"current free space"),
                ))
            elif not status.get("available"):
                report.add(Probe(
                    "retention_floor", ok=None, value=status,
                    detail=(f"floor {state.floor_days}d since {state.set_on}, but auto cannot be "
                            f"measured right now: {status.get('reason')}"),
                ))
            else:
                report.add(Probe(
                    "retention_floor", ok=True, value=status,
                    detail=(f"floor {state.floor_days}d since {state.set_on}; holding "
                            f"{status['days']}d (disk supports {status.get('disk_days')}d)"),
                ))
    except Exception as exc:  # noqa: BLE001 - a health probe must never take out the report
        report.add(Probe(
            "retention_floor", ok=False,
            detail=f"the retention ratchet could not be checked: {type(exc).__name__}: {exc}",
        ))

    # ── THE ACCOUNT STORE (audit F090) ───────────────────────────────────────────────────────────
    #
    # THE HEALTH VIEW WAS BLIND TO THE LOGIN GATE. Nothing in this module read `user_store`,
    # `has_users` or `USERS_CONFIGMAP`, so a store that could not be read produced no probe, no
    # failure, and an overall report that read green -- while every API read was served WITHOUT AN
    # ACCOUNT. The only signal anywhere was `accounts_note` on `/api/session`, and an operator who is
    # not signed in may never fetch that.
    #
    # The open-read behaviour itself is DELIBERATE and is not changed (see `_accounts_on`: a store
    # that cannot answer is treated as unprovisioned so a broken store cannot lock everyone out of
    # the dashboard). What was missing is that the condition is invisible. This probe makes it a red
    # row instead of a silent posture change.
    #
    # THREE STATES, because "no accounts yet" and "cannot read the accounts" are different facts:
    #
    #   ok=None  the store could not be read, so the gate is off FOR NOW and will be retried. Not a
    #            failure of the pipeline, and not a pass either -- `None` is exactly "measured, and
    #            not applicable".
    #   ok=False the gate is armed but the store is EMPTY, which cannot happen after a successful
    #            bootstrap and means the accounts were lost.
    #   ok=True  accounts exist and reads are gated.
    #
    # No store was handed in (the CLI path) -> `None` with a reason, rather than omitting the row.
    if user_store is None:
        report.add(Probe(
            "account_store", ok=None,
            detail="not probed: no account store available in this process (the worker has none; "
                   "the GUI reports it)",
        ))
    else:
        def _store_state():
            # Deliberately re-reads rather than trusting the cache: F090 was that a FAILED read used
            # to be cached permanently, so a cached "no accounts" is the exact condition this probe
            # must not report as healthy. `load()` now only caches an answered read, so this is the
            # live state.
            records = user_store.snapshot()
            return len(records), getattr(user_store, "exists", None)

        try:
            n_users, exists = _store_state()
            if exists is None:
                report.add(Probe(
                    "account_store", ok=None,
                    detail=(
                        "the account store could not be read, so the login gate is OFF and the "
                        "dashboard is serving reads WITHOUT an account. It is retried on the next "
                        "request, so a transient API failure heals on its own; a persistent one is "
                        "an open dashboard. Check the GUI pod's RBAC and the Kubernetes API."
                    ),
                    value={"users": n_users, "exists": None},
                ))
            elif n_users == 0:
                report.add(Probe(
                    "account_store", ok=False,
                    detail=(
                        "the account store exists but holds NO accounts, so the login gate is OFF. "
                        "Bootstrap creates the admin on first startup, so this should not persist -- "
                        "the accounts may have been lost."
                    ),
                    value={"users": 0, "exists": True},
                ))
            else:
                report.add(Probe(
                    "account_store", ok=True,
                    detail=f"{n_users} account(s); reads are gated",
                    value={"users": n_users, "exists": True},
                ))
        except Exception as exc:  # noqa: BLE001
            _probe_failed(report, "account_store", exc, 0.0)

    # 9. THE TAP ITSELF — ALIVE, OR MERELY CONFIGURED?
    #
    # ── EVERY PROBE ABOVE INFERS CAPTURE FROM THE ROWS THAT ARRIVE (measured 2026-11-17) ─────────
    #
    # And "no rows" is the same fact whether the network is quiet, the filter is wrong, softflowd
    # is stuck, or the capture process is dead. That ambiguity is what let a sixteen-hour outage
    # read as a quiet night, and it is why the tap now publishes its own state once per tick
    # (`weirvern.tap.publish_state`): a PID, its targets, how many segments it has summarised, the
    # ring's size, and the last thing that went wrong. The file lives on a hostPath because the
    # tap, the worker and this process are three different containers.
    #
    # TRI-STATE, like every other probe here. No state file on a box that is not running an active
    # tap is NOT APPLICABLE, not a failure: a deployment fed by an external exporter has no tap to
    # be alive. On a box configured for `netflow_mode=active` the file is the contract, and its
    # absence is the fault.
    #
    # THE THRESHOLD IS DERIVED FROM THE PUBLISH CADENCE (TICK_S = 15s), not a literal, for the same
    # reason `detect_loop` derives its own: three ticks tolerates one slow pass and one lost write
    # without hiding a dead process.
    started = time.perf_counter()
    try:
        report.add(_capture_probe(settings))
    except Exception as exc:  # noqa: BLE001
        _probe_failed(report, "capture", exc, (time.perf_counter() - started) * 1000)
    if report.probes:
        report.probes[-1].latency_ms = (time.perf_counter() - started) * 1000

    # 10. THE FEED ITSELF — CARRYING THE NETWORK, OR ONLY THE NOISE FLOOR?
    #
    # ── A LIVE TAP ON A DEAD MIRROR IS THE FAILURE THE PROBE ABOVE CANNOT SEE (measured 2026-11-17)
    #
    # The tap published state every tick through a sixteen-hour outage and this panel stayed green,
    # because "alive" was the question being asked and the answer was true. Flows had fallen from
    # 12.4M an hour to about 300, all of them broadcast or multicast, so the rows were FRESH too:
    # freshness cannot separate a quiet network from a port that is no longer mirrored. What can is
    # the KIND of traffic -- on a live LAN nearly every flow has a unicast destination, and on a dead
    # mirror none do while the noise floor keeps producing. `_feed_probe` asks exactly that.
    started = time.perf_counter()
    try:
        report.add(_feed_probe(client, settings))
    except Exception as exc:  # noqa: BLE001
        _probe_failed(report, "feed", exc, (time.perf_counter() - started) * 1000)
    if report.probes:
        report.probes[-1].latency_ms = (time.perf_counter() - started) * 1000

    # 10. DID THE DETECTION SWEEP PASS ITS OWN CONTROLS? A run that cannot show a 100x departure
    # outranking an ordinary transfer is DEGRADED, and the panel should say so rather than leave an
    # operator to infer it from a calm-looking chart.
    started = time.perf_counter()
    try:
        report.add(_controls_probe(settings))
    except Exception as exc:  # noqa: BLE001
        _probe_failed(report, "controls", exc, (time.perf_counter() - started) * 1000)
    if report.probes:
        report.probes[-1].latency_ms = (time.perf_counter() - started) * 1000

    # 11. DID THE OUT-OF-BAND WATCHDOG RUN, AND COULD IT ACTUALLY PAGE?
    #
    # The watchdog is a separate CronJob (k8s/36-watchdog-cronjob.yaml), so this process cannot
    # see it by asking its own memory. Its last verdicts are in `weirvern.health`; the one that
    # matters most is `watchdog_delivery`. `disabled` is this version's documented policy
    # (alerts are console records, nothing is sent) and is reported as a note, not a fault;
    # `unconfigured` means someone asked for delivery and is not getting it, and is red.
    started = time.perf_counter()
    try:
        report.add(_watchdog_probe(client))
    except Exception as exc:  # noqa: BLE001
        _probe_failed(report, "watchdog", exc, (time.perf_counter() - started) * 1000)
    if report.probes:
        report.probes[-1].latency_ms = (time.perf_counter() - started) * 1000

    # ── DEMO MODE: THE LIVE-FEED VERDICTS DO NOT APPLY ─────────────────────────────────────────
    #
    # A seeded box has no capture, and it never had one, so `ingest_freshness`, `zeek_freshness`
    # and `detect_loop` describe feeds and a loop that were never meant to exist. Left alone they
    # read green for the first fifteen minutes after seeding and then turn red for a reason the
    # operator cannot fix, which is exactly the always-failing panel people stop reading.
    #
    # They are KEPT AS ROWS, because a missing row is indistinguishable from a passing one (F081),
    # and marked NOT APPLICABLE (`ok=None`) with the reason. The `demo_mode` row is what the GUI
    # banner reads and what tells a reader the panel is not describing a live deployment.
    try:
        from weirvern import demo_state  # noqa: PLC0415

        demo = demo_state.read(client)
    except Exception:  # noqa: BLE001 - an older schema simply has no demo mode
        demo = None
    if demo and demo["enabled"]:
        report.add(Probe(
            "demo_mode", ok=True,
            detail=(f"seeded demo data ({demo['hosts']} hosts, seed {demo['seed']}); "
                    "live feed checks are off"),
            value=demo,
        ))
        for probe in report.probes:
            if probe.name == "models":
                # THE MODELS CARD IS SEEDED TOO. Eligibility and staleness are facts about a real
                # training run; in demo mode there was no run, so reporting either answer would be
                # inventing one. Not applicable, with the reason on the probe.
                probe.ok = None
                probe.detail = ("demo mode: models and calibration are seeded; eligibility, "
                                "staleness and retraining are not measured.")
            elif probe.name in ("ingest_freshness", "zeek_freshness", "detect_loop", "feed",
                                "watchdog", "controls", "fingerprint_feed"):
                probe.ok = None
                # REPLACE THE DETAIL. Prefixing kept the live wording ("FLOW INGEST HAS
                # STOPPED", "run kubectl ...") in a card that was marked N/A, which read as a
                # contradiction on the demo's Health tab.
                probe.detail = {
                    "ingest_freshness": "demo mode: seeded flows, not a live feed; freshness is not measured.",
                    "zeek_freshness": "demo mode: seeded Zeek records, not a live feed; freshness is not measured.",
                    "detect_loop": "demo mode: detection results are seeded; the loop is not measured.",
                    "feed": "demo mode: seeded flows, not a live feed.",
                    "controls": "demo mode: control verdicts are seeded.",
                    "watchdog": "demo mode: the watchdog is not running for seeded data.",
                    "fingerprint_feed": ("demo mode: host identification is seeded; the "
                                         "fingerprint feed is not measured."),
                }.get(probe.name, "demo mode: not measured on seeded data.")
    return report


# Setting names that must NEVER be sent to a browser. The GUI has no authentication, so anything
# it returns is readable by anyone who can reach the port -- and this list is a DENY-list applied
# by name, so a new secret added to Settings later is caught by the pattern rather than by someone
# remembering to add it here.
_SECRET_HINTS = ("password", "token", "secret", "key", "credential", "passwd")

# Names that carry a credential but do NOT read like one. The pattern above catches the obvious
# cases and anything named consistently in future; these are the exceptions whose names would
# otherwise sail through -- `pushover_user` is the Pushover USER KEY, an account identifier that
# is only useful together with the API token, so it is a secret with an innocuous name.
# Pattern first, then explicit: a name that does not announce itself still has to be listed.
_SECRET_NAMES = frozenset({"pushover_user_key", "pushover_api_token"})


def _is_secret(name: str) -> bool:
    """Whether a setting's VALUE must be withheld from an unauthenticated page."""
    low = name.lower()
    return low in _SECRET_NAMES or any(hint in low for hint in _SECRET_HINTS)


def _redact(name: str, value):
    """A setting's display value: the value, or the fact that it is set.

    A secret is reported as SET or NOT SET rather than blanked, because "unset" and "hidden" are
    different facts and an operator debugging an authentication failure needs to know which one
    they have. The value itself never leaves the process.
    """
    # A BOOLEAN IS NEVER A SECRET. `capture_password` name-matches the pattern but its value is
    # a switch, not a credential -- and hiding it as "(not set)" would take away exactly the fact
    # an operator needs ("are we capturing passwords?"). Redaction applies to the value a secret
    # would carry, so a bool is reported as the state it is.
    if isinstance(value, bool):
        return "enabled" if value else "disabled"
    if _is_secret(name):
        if value in (None, ""):
            return "(not set)"
        return f"(set, {len(str(value))} chars)"
    if value in (None, ""):
        return "(not set)"
    return value


# The settings worth showing, grouped as the Settings tab displays them. Listed EXPLICITLY rather
# than introspected: a settings object is not a data model, and dumping every attribute would
# expose internals (paths, credentials) through an unauthenticated port by accident.
#
# EVERY row also carries a plain-language explanation (see `_SETTINGS_HELP` below), rendered as
# the "?" help on the Settings tab. Written for an operator setting this up for the first time:
# what the setting does, what the default is, and what happens when it changes. A settings page
# that shows a value without explaining it forces the reader into the source, which is the
# opposite of "setup should be easy".
_SETTINGS_GROUPS: list[tuple[str, str, list[tuple[str, str]]]] = [
    ("detect", "Detection", [
        ("retrain_every_h", "retrain every (h)"),
        ("retrain_window_h", "retrain window (h)"),
        ("detect_interval_s", "detect interval (s)"),
        ("base_threshold", "alert threshold"),
        ("min_agreement", "minimum agreement"),
        # The corroboration bar for high/critical escalation. Now a real Settings field:
        # it was previously a detector constant that the GUI advertised as editable, so an
        # edit validated and changed nothing. A row exists only while a field exists behind it.
        ("strong_signal", "strong signal bar"),
    ]),
    ("sensor", "Weirling", [
        ("sensor_mode", "mode"),
        ("zeek_iface", "Zeek interface"),
        ("zeek_ifaces", "additional Zeek interfaces"),
        ("capture_iface", "siphon capture interface"),
        ("interface_networks", "interface network names"),
        ("mgmt_iface", "management interface"),
        ("zeek_log_dir", "Zeek log dir"),
        ("tail_file", "NetFlow tail file"),
        ("intercept_targets", "intercept targets"),
        # These three are NOT Settings attributes -- the CLI reads them from the environment
        # directly (`weirvern intercept` falls back to them) and they are ConfigMap keys. They
        # are still worth showing, because enabling siphon mode depends on them. `_SOURCE` records
        # that they come from the environment rather than from the settings object, so the row
        # does not pretend to be a preference it is not.
        ("intercept_segment", "intercept segment"),
        ("intercept_addr", "intercept address"),
        ("intercept_gateway", "intercept gateway"),
        # The per-NIC document. One row, but it holds a plan per interface; the NIC sheets
        # write it. Kept visible so an operator can inspect the exact JSON being applied.
        ("intercept_plans", "per-NIC plans (JSON)"),
        # The IN-LINE channel: two ports, one bridge, enforcement without siphon.
        ("channel_upstream", "channel upstream port"),
                ("channel_downstream", "channel downstream port"),
        # Whether the in-line channel's crossing traffic becomes flow records.
        ("channel_netflow", "channel flow capture"),
        # The other in-line source: a live siphon intercept relays through this box too, and its
        # traffic can be metered the same way. One tap per box -- see the tooltip.
        ("siphon_netflow", "intercept flow capture"),
        ("netflow_mode", "NetFlow source"),
        ("netflow_iface", "active NetFlow interface"),
        # Traffic exclusion. Editable, because a scanner appearing on the network is exactly the
        # thing an operator needs to respond to without a redeploy.
        ("exclude_cidrs", "exclude from learning"),
        ("capture_exclude_cidrs", "exclude at capture"),
    ]),
    # DNS-VIEW BEHAVIOUR, NOT A SENSOR'S (WSM-1, 2026-10-18). reverse_dns used to sit in the
    # Weirling group, which made "weirling settings" mean the capture AND the DNS view. It is
    # read by the resolver, not by a capture process, so it owns a group the weirling sheet
    # never renders.
    ("dns", "Reverse DNS", [
        ("reverse_dns", "reverse DNS"),
    ]),
    ("sluice", "Sluice Gate", [
        ("sluice_block_domains", "domain blocking"),
        # THE GATE, WHERE ITS SWITCHES LIVE. These five were ConfigMap-only until now: operating
        # the gate meant a patch and a worker restart. Read by the worker, verified from the
        # kernel, and bounded by the same rules the validator enforces (see SETTING_CONTROLS).
        ("sluice_enabled", "enforcement"),
        ("sluice_iface", "enforcement interface"),
        ("sluice_criticality", "block on detections"),
        ("sluice_auto_score", "auto-block threshold"),
        ("sluice_max_block_s", "longest block (s)"),
        ("sluice_interval_s", "re-check interval (s)"),
    ]),
    ("blocklists", "Blocklists", [
        ("blocklist_sync_hours", "sync every (h)"),
    ]),
    ("runtime", "Storage and runtime", [
        ("clickhouse_host", "ClickHouse host"),
        ("clickhouse_port", "ClickHouse port"),
        ("clickhouse_db", "ClickHouse database"),
        ("clickhouse_user", "ClickHouse user"),
        ("clickhouse_password", "ClickHouse password"),
        # THE RETENTION WINDOW (weirvern/retention.py). 'auto' derives it from free disk and
        # the observed ingest; an explicit number overrides it. Lowering is destructive, and
        # the help says so before the operator touches the control.
        ("data_retention_days", "data retention (auto or days)"),
        ("data_retention_ratio", "retention disk budget (%)"),
        ("model_dir", "model directory"),
        ("pushover_enabled", "Pushover"),
        ("pushover_user_key", "Pushover user key"),
        ("pushover_api_token", "Pushover API token"),
        ("pushover_cooldown_s", "Pushover cooldown (s)"),
        ("pushover_max_per_hour", "Pushover max/hour"),
        ("namespace", "namespace"),
        ("version", "version"),
    ]),
]


# PLAIN-LANGUAGE EXPLANATIONS, one per settings row, rendered as the "?" help on the Settings
# tab. Written for an operator who has just deployed Weirvern and is reading the panel top to
# bottom: what this value DOES, what the default is, and what happens when it changes. Kept
# beside the row list so a new row cannot ship without someone having to write one -- a test
# asserts every rendered row has help text.
_SETTINGS_HELP: dict[str, str] = {
    # -- the gate's domain switch and the lists' cadence (2026-10-16)
    "sluice_block_domains": (
        "Whether block-mode DOMAIN rules reach the kernel. On (default), a domain rule in block "
        "mode compiles into the gate's sets and drops what its name resolves to. Off, those "
        "rules keep recording and alerting while address rules keep enforcing -- the switch for "
        "'watch the names first, arm later'. Applying it restarts the worker."),
    "blocklist_sync_hours": (
        "How often imported DNS lists are re-fetched, in hours. Default 24. Lists change between "
        "fetches; a shorter cadence brings new names in sooner at the cost of more downloads. "
        "Disabled lists are skipped either way; custom names are never fetched -- they are yours."),
    # -- detection
    "retrain_every_h": (
        "How often the detectors are retrained on the last training window. Default 6 hours. "
        "Shorter means the models track a changing network faster but use more CPU; longer "
        "means training happens less often and a shift in traffic takes longer to be learned. "
        "The worker restarts are not needed for this one -- it is read on the next sweep."),
    "retrain_window_h": (
        "How much history is used to train the detectors, in hours. Default 72 (3 days). This "
        "window should cover at least one full work-week-ish cycle of your network so 'normal' "
        "includes both busy and quiet periods. Longer is better for stability but slows training "
        "and uses more memory."),
    "detect_interval_s": (
        "How often the detection sweep runs, in seconds. Default 300 (5 minutes). Every sweep "
        "scores the newest flow windows and can raise an alert, so this is also the maximum "
        "delay between suspicious traffic happening and an alert firing."),
    "base_threshold": (
        "The score a host-window must reach (0-1) before it is considered an anomaly at all. "
        "Default 0.35. Lower means more alerts and more false positives; higher means fewer "
        "alerts but a real attack may pass unnoticed. The Models tab's near-miss panel shows "
        "what almost crossed this line, which is the honest way to move it."),
    "min_agreement": (
        "The fraction of detectors that must agree (0-1) before a score is taken seriously. "
        "Default 0.33. At 0.33 with four detectors, two of them agreeing is enough. Raising it "
        "toward 1.0 demands consensus and cuts false positives, at the cost of missing attacks "
        "only one detector's method can see."),
    "strong_signal": (
        "The score (0-1) at which a single detector counts as a STRONG signal for escalation to "
        "high/critical severity. Default 0.85. A single strong detector escalates only when "
        "corroborated by a second detector or by a structural signature (like a zero-byte scan)."),
    # -- retention
    "data_retention_days": (
        "How many days the detection and ripple tables keep their rows — raw and windowed "
        "flows, the Zeek conn/DNS/HTTP/TLS/SSH/notice/weird logs, the identity channels the "
        "ripple layer reads, and its own evidence store. 'Auto' (the default) works the number "
        "out from the free space on ClickHouse's disk and the ingest rate it has actually "
        "measured, and re-derives on every start and apply; the row shows that arithmetic. "
        "The highest window ever derived becomes a RATCHET FLOOR: free space falling does not "
        "shorten retention below it, because that would delete history nobody chose to delete. "
        "The floor only falls when an apply explicitly asks to reset it and gives a reason. If "
        "honouring the floor would need more than 85% of the volume, the control refuses it and "
        "holds the longest window the disk can support, which the row states in the same "
        "sentence. An explicit 7-365 days overrides auto, and is refused above what the disk "
        "can hold. LOWERING IT IS DESTRUCTIVE: ClickHouse expires every older row on its next "
        "merge, and that cannot be undone. The 24h ripple scale needs 30 days of history, so "
        "very small disks cannot support it — the row says so rather than pretending."),
    "data_retention_ratio": (
        "The share of FREE ClickHouse disk space the retained tables may occupy. Default 40%. "
        "The rest is MERGE HEADROOM: ClickHouse needs room to compact parts and run mutations, "
        "and a table budgeted to the last byte stops accepting inserts exactly when it is "
        "biggest. Above 70% the next merge can fill the disk, so the control refuses it; below "
        "10% one busy hour moves the derived window by days. Only used while data retention is "
        "'Auto' — an explicit day count ignores it, though it is still checked against it. "
        "Lowering it is an explicit decision: the ratchet floor keeps the old window until the "
        "apply asks to reset the floor and gives a reason."),
    # -- sensor
    "sensor_mode": (
        "'loch' (default) watches traffic passively from a mirrored/SPAN port or TAP -- it "
        "cannot affect your network. 'siphon' puts this host in the traffic path by ARP-forging "
        "the gateway mapping, so it can see traffic a mirror cannot AND must never fail closed. "
        "Switching to siphon requires the siphon overlay to be applied first (it grants the "
        "weirling and the worker their capabilities; the mode gate checks it) and it starts the "
        "supervised intercept. Changing this restarts the capture sensor and the worker."),
    "zeek_iface": (
        "The network interface the weirling CAPTURES from -- the dedicated NIC connected to a "
        "switch mirror/SPAN port or a passive TAP. It must not be the same interface as the "
        "management port, and should not be a bridge member: a weirling pointed at the wrong NIC "
        "captures mostly broadcast noise and looks healthy while seeing almost nothing."),
    "zeek_ifaces": (
        "Additional capture ports for Zeek, comma-separated (for example eth1,eth2). Zeek reads "
        "all of them as one capture, so a weirling with more than one mirrored segment can see "
        "the whole network. Leave empty to capture only the Zeek interface above."),
    "capture_iface": (
        "The ONE interface the siphon intercept borrows when it puts this weirling in the traffic "
        "path. It must be one of the capture ports and must not be the management interface. "
        "Empty means use the Zeek interface. This is separate from Zeek's capture list so Zeek "
        "can still watch every mirrored segment while only one is redirected."),
    "interface_networks": (
        "Human names for interfaces, comma-separated as iface=label (eth1=Servers,eth2=DMZ). "
        "They are labels, not addressing: the anomaly list shows the name beside the CIDR so an "
        "operator can tell which segment an alerted host sits on without translating a subnet."),
    "mgmt_iface": (
        "The interface carrying the default route, SSH and the cluster API. The weirling never "
        "captures from it; it is used to DETECT when the capture interface is pointed at the "
        "wrong NIC. Changing it restarts the weirling briefly."),
    "channel_upstream": (
        "The port of an IN-LINE weirling that faces the NETWORK (toward the router/switch), for "
        "when this box sits physically between a device and the network instead of on a mirror "
        "port. With CHANNEL_DOWNSTREAM it forms one bridge, and the Sluice Gate's blocks then "
        "drop real traffic while the weirling stays in passive 'loch' mode -- nothing is forged. "
        "Leave both empty for a normal passive sensor."),
    "channel_downstream": (
        "The port that faces the PROTECTED DEVICE or segment. Both channel ports must be "
        "different interfaces, wired in line and joined into one bridge. The gate verifies "
        "that from the kernel -- ports on one forwarding bridge, link up, bridge-nf enabled -- "
        "before it will claim the channel is active, and names exactly what is missing when "
        "it is not."),
    "siphon_netflow": (
        "While a siphon intercept is live, the sensor's own interface is metered the way the "
        "channel's ports are: bounded capture segments, summarised into IPFIX, into the same "
        "`flows` table the channel and any exporter feed. Never on a configured-but-dead intercept "
        "(that would be records of nothing), and it yields to the channel selection when both are "
        "set, because two taps would count each conversation twice."),
    "netflow_mode": (
        "Whether NetFlow comes from another device or from this sensor. 'passive' makes the "
        "sensor listen for NetFlow sent by another device. 'active' makes the sensor "
        "summarise its own capture: the live siphon relay while intercepting, or the mirrored "
        "port in loch mode. 'auto' preserves the old behaviour."),
    "netflow_iface": (
        "The port(s) an ACTIVE flow probe samples in loch mode, comma-separated. Empty "
        "resolves to the Zeek interface. In siphon mode the probe follows the selected "
        "siphon capture interfaces, because those are the ports the relay crosses; a "
        "comma-separated list starts one probe per NIC."),
    "channel_netflow": (
        "Whether the traffic crossing the IN-LINE channel is summarised into NetFlow records. "
        "'off' (the default) collects nothing from the channel; 'upstream' or 'downstream' names "
        "which port the probe samples -- either port sees every frame crossing the box, so one "
        "is enough. The records go to this deployment's own collector, so they land in the same "
        "Netflow tab and the same model features as the router's export. The probe runs only "
        "while the channel is verified active."),
    "sluice_enabled": (
        "Whether the Sluice Gate enforces block rules at all. Default off, on purpose: "
        "installing Weirvern must not start blocking traffic before anyone has looked at what "
        "it sees. While off, the gate is disarmed and any table left behind by a previous run "
        "is removed; while on, live rules are compiled into the kernel and every block is "
        "TTL-bounded. Turning it off is the one-click way to stop all blocking."),
    "sluice_iface": (
        "The interface the gate enforces on. Empty (the default) resolves automatically: the "
        "channel's bridge when one is verified active, otherwise the capture interface -- "
        "which is what you want on a normal deployment. The management interface is refused: "
        "blocking on the management path would cut off SSH and the cluster API."),
    "sluice_criticality": (
        "'off' (default) means the ensemble's detections alert but never block. 'high' blocks "
        "only high-severity detections with strong agreement, for 30 minutes; 'medium' also "
        "blocks medium severity, for 15 minutes; 'strict' is the widest net. The policy's own "
        "severity and confidence floors still apply, every block lapses on its own, and the "
        "policy only acts while the gate is enabled."),
    "sluice_auto_score": (
        "The operator's own auto-block line, on the fused 0-1 score the ensemble produces. "
        "0 (the default) is off. Set it to 0.9 and any detection scoring 0.9 or above is "
        "blocked on the gate's next pass, for up to the longest-block ceiling; lower it and "
        "more is blocked. It works independently of the severity policy above -- a detection "
        "that clears either one is blocked -- and it only acts while the gate is enabled and "
        "a verified enforcement path is live, so watch the rules the gate files before "
        "lowering it."),
    "sluice_max_block_s": (
        "The ceiling on how long a single block may last, in seconds. Default 3600 (one "
        "hour), maximum 604800 (a week -- the same ceiling the Sluice tab's rule form "
        "offers). The criticality policy's own TTL (15-30 minutes) is usually shorter; this "
        "bound exists so no rule can outlive the operator's intent."),
    "sluice_interval_s": (
        "How often the gate re-evaluates its rules, in seconds. Default 60. This is the "
        "maximum delay between filing a block and it being enforced, and between a rule "
        "lapsing and it being lifted -- the worker sleeps in slices no longer than this so "
        "the promise holds. Lower is fresher at the cost of more frequent rule-store reads."),
    "zeek_log_dir": (
        "Where the worker reads Zeek's logs from inside the pod. Default /zeek/logs, shared "
        "between the Zeek capture and the worker via a host directory. Change only if you moved "
        "that mount in the manifests."),
    "tail_file": (
        "The file goflow2 writes NetFlow/sFlow records to as JSONL, which the worker tails. "
        "Default /data/flows.jsonl. Both processes are pinned to the same node because this is "
        "a file, not a network stream."),
    "intercept_targets": (
        "Which hosts the siphon intercept targets, when SENSOR_MODE is 'siphon'. "
        "Comma-separated addresses or CIDRs (CIDRs expand to their hosts), or '*' "
        "for every host on the segment. EMPTY MEANS "
        "NOTHING IS INTERCEPTED: switching the mode does not divert any traffic by "
        "itself. The worker supervises the intercept, so this list (with segment, "
        "address and gateway below) is what it uses."),
    "intercept_segment": (
        "The network segment (CIDR) the siphon intercept operates on, e.g. "
        "198.51.100.0/24. This IS the blast radius: every host in it would have its ARP "
        "cache forged, so name it explicitly. Must match a segment you are authorised "
        "to monitor."),
    "intercept_addr": (
        "The address the intercept assumes on the capture interface while it relays "
        "traffic (the 'one-armed router' address). It must be an address nothing else "
        "uses; the CLI can suggest free ones (`weirvern intercept --dry-run`). Siphon "
        "refuses to start without it."),
    "intercept_gateway": (
        "The gateway address whose identity is forged for the targeted hosts during a "
        "siphon intercept. The watchdog restores these mappings on every exit path, "
        "including crashes. Never name the sensor's own management gateway address."),
    "intercept_plans": (
        "Per-interface plans, one entry per NIC, e.g. "
        "{\"eth1\":{\"capture\":true,\"siphon\":true,\"segment\":\"192.0.2.0/24\","
        "\"addr\":\"192.0.2.10\",\"gateway\":\"192.0.2.1\"}}. The NIC sheets write this "
        "document; each interface gets its own forwarding table and its own gate, so "
        "configuring one NIC never edits another. The management NIC is refused."),
    "reverse_dns": (
        "'private' (default) resolves only private addresses, so lookups stay on your network. "
        "'all' also resolves public addresses, which sends every external destination in your "
        "flow data to a DNS resolver -- that leaks what you talk to, so it is explicit. 'off' "
        "disables lookups entirely; addresses display without names."),
    "exclude_cidrs": (
        "Networks excluded from LEARNING, comma-separated (e.g. 192.0.2.0/24). Traffic from "
        "these networks still reaches the weirling and is counted, but the models are not trained "
        "on it, so known-busy scanners do not become each host's 'normal'. Use this for hosts "
        "whose traffic would drown out real anomalies."),
    "capture_exclude_cidrs": (
        "Networks dropped AT CAPTURE, comma-separated. Zeek never records this traffic at all, "
        "so it cannot be reviewed later -- prefer the learning-exclusion list above if you may "
        "want the evidence. Use this only for traffic that must never be stored."),
    # -- runtime
    "clickhouse_host": (
        "Hostname of the ClickHouse service. Default 'clickhouse', the in-cluster Service name. "
        "Change only for an external database."),
    "clickhouse_port": (
        "ClickHouse's HTTP interface port. Default 8123. Change only for an external database "
        "on a non-standard port."),
    "clickhouse_db": (
        "The database holding Weirvern's tables. Default 'weirvern'. The schema Job creates it "
        "if missing."),
    "clickhouse_user": (
        "The ClickHouse user the worker connects as. Default 'weirvern', created by the schema "
        "Job alongside the password below."),
    "clickhouse_password": (
        "The ClickHouse password for the user above. Reported as set/not-set only, never in "
        "value, and never editable from this page: it is a credential, read from the "
        "'weirvern-secrets' Secret at startup."),
    "model_dir": (
        "Where trained model artifacts are saved. Default /models, on a PersistentVolume, so "
        "retrained baselines survive pod restarts. Point this at a volume or you will retrain "
        "from scratch after every restart."),
    "pushover_enabled": (
        "Whether real push notifications are sent. 'off' (default) logs only: every alert is "
        "formatted, recorded to alert_events with reason 'log-only', and nothing is sent. Turn "
        "it ON only after setting both Pushover keys below; enabling without keys fails "
        "visibly, not silently."),
    "pushover_user_key": (
        "Your Pushover user key (from your Pushover account dashboard). Set/not-set only, "
        "never in value. Required before push notifications can be enabled."),
    "pushover_api_token": (
        "The Pushover application API token (created under 'Create an Application' on "
        "pushover.net). Set/not-set only, never in value. Together with the user key above, "
        "this is what delivers alerts to your phone."),
    "pushover_cooldown_s": (
        "Per-source alert cooldown in seconds. Default 1800 (30 minutes): after an alert for a "
        "host, further alerts for the SAME host are suppressed for this long, so one noisy host "
        "cannot flood your phone."),
    "pushover_max_per_hour": (
        "Global cap on alerts per hour. Default 20. Once reached, additional alerts are "
        "suppressed (and counted as suppressed in the Health tab's alert audit) until the hour "
        "rolls over."),
    "namespace": (
        "The Kubernetes namespace the deployment runs in. Default 'weirvern'. Shown for "
        "reference; changing it requires re-applying the manifests, not this page."),
    "version": (
        "The image tag the deployment is actually running, read from the cluster. A version "
        "that differs from what you deployed means a rollout did not finish."),
}


def _running_version(backend) -> str:
    """The version of the code serving this page.

    TWO SOURCES, AND THE ORDER MATTERS. The running image tag is a MEASUREMENT of what is
    deployed; the in-package `__version__` is a statement about the code itself. Prefer the
    measurement when the cluster is reachable.

    The literal alone was the original bug: it read 0.4.0 while the deployment ran 0.5.6, because
    nothing tied the two together. That is now tied by a test
    (test_the_package_version_matches_the_image_tag_declared_in_the_transformer), so the fallback
    is checked rather than trusted.

    The fallback EXISTS because this pod often cannot reach the cluster at all -- the GUI image
    ships no `kubectl` and the Deployment sets automountServiceAccountToken: false. Requiring a
    cluster read would mean reporting "(unknown)" on the normal deployment, which tells an
    operator nothing when they are trying to confirm what they are running.
    """
    if backend is not None:
        try:
            tag = _version_from_backend(backend)
            if tag:
                return tag
        except Exception:  # noqa: BLE001
            pass
    try:
        from weirvern import __version__  # noqa: PLC0415

        return __version__
    except Exception:  # noqa: BLE001
        return "(unknown)"


def _version_from_backend(backend) -> str:
    """The running image tag, or "" when the cluster cannot answer."""
    try:
        ps = backend.ps()
    except Exception:  # noqa: BLE001
        return ""
    best = ""
    for svc in ps or []:
        name = (getattr(svc, "name", "") or "").lower()
        image = getattr(svc, "image", "") or ""
        if not image:
            continue
        tag = image.rsplit(":", 1)[-1] if ":" in image else image
        # Prefer the GUI's own image (this page IS the GUI), then the worker: both are built from
        # the same Containerfile, so either answers "what version is deployed".
        if "gui" in name:
            return tag
        if "worker" in name and not best:
            best = tag
    return best


def settings_overview(settings=None, namespace: str = "", backend=None,
                      configmap: dict | None = None,
                      retention_status: dict | None = None) -> dict:
    """The EFFECTIVE configuration, for the Settings tab. Read-only by design.

    WHY READ-ONLY. The GUI is served on a LAN port with no authentication. Anything an HTTP
    request can write is therefore a way to reconfigure a sensor from the network -- and the
    About tab carried the same reasoning before it was removed. So this reports what is running
    and where to change it, rather than offering knobs it cannot safely accept.

    SECRETS ARE REPORTED AS SET OR NOT SET, never in value. The redaction is by NAME pattern, so
    a new credential added later is caught by the pattern rather than by memory.

    `configmap` IS THE LIVE CLUSTER CONFIGURATION, when the caller has it. THIS PROCESS'S OWN
    ENVIRONMENT IS NOT THE TRUTH: a deployed GUI pod read its ConfigurationMap once at startup,
    and a settings change restarts the WORKER (which reads the new mode) -- not the GUI. So
    after an operator applied `SENSOR_MODE=siphon` and the intercept was demonstrably running,
    the tab still rendered `loch` from the pod's frozen startup env, and the operator
    reasonably concluded the apply had failed. Measured on the first live test, 2026-09-22.
    With the live map passed in, every non-secret row whose ConfigMap key exists is rendered
    from the CLUSTER's value, so the tab shows what is actually running regardless of when
    this process started. None keeps the old behaviour for callers without cluster access
    (workstation runs, tests).
    """
    import os

    rows: dict[str, list[dict]] = {}
    for key, _title, fields in _SETTINGS_GROUPS:
        out: list[dict] = []
        for attr, label in fields:
            value = getattr(settings, attr, None) if settings is not None else None
            # WHERE the value came from. Without this, "the field does not exist", "the field is
            # set but empty" and "the field is unset" all render identically as "(not set)" --
            # which is how three rows for non-existent fields survived review.
            source = ("setting" if (settings is not None and hasattr(settings, attr))
                      else "env")
            if attr in ("reverse_dns", "namespace", "version"):
                source = "derived"
            if attr == "reverse_dns":
                # Not a Settings field: the resolver reads it from the environment directly.
                value = os.environ.get("WEIRVERN_REVERSE_DNS") or "private (default)"
            elif attr == "namespace":
                # runtime.NAMESPACE is the single definition the backends use; asking it rather
                # than threading a parameter means this row cannot disagree with the cluster the
                # rest of the page is describing.
                if not namespace:
                    try:
                        from weirvern.admin.runtime import NAMESPACE as _NS  # noqa: PLC0415

                        namespace = _NS
                    except Exception:  # noqa: BLE001
                        namespace = "(unknown)"
                value = namespace or "(unknown)"
            elif attr == "version":
                # NOT `weirvern.__version__`: that literal reads 0.4.0 while the image tag is
                # 0.5.6, so it would tell an operator they are running a version they are not.
                # A wrong version is worse than no version -- it makes every other row suspect.
                # The running image is authoritative, and it is only knowable from the cluster.
                value = _running_version(backend)
            elif value is None:
                # Fall back to the environment: these keys are env-driven and the process may be
                # reading them from the ConfigMap rather than a literal default. The name is
                # uppercased, which is the convention every key in this project follows.
                value = os.environ.get(attr.upper())
            # THE LIVE CLUSTER VALUE WINS OVER THIS PROCESS'S FROZEN VIEW, for every
            # non-derived row whose ConfigMap key actually exists. The pod's env was read
            # once at startup and a settings change restarts the WORKER, not the GUI -- so
            # without this the tab showed `loch` through a demonstrably running intercept
            # (measured, first live test). Secrets are exempt: their value is never carried
            # here either way, and a ConfigMap row for one does not exist.
            from weirvern.admin import cluster_config as _cc  # noqa: PLC0415

            if configmap is not None and source != "derived":
                cm_value = configmap.get(_cc.to_configmap_key(attr))
                if cm_value is not None and not _is_secret(attr):
                    value = cm_value
                    source = "cluster"
            out.append({
                "key": attr,
                "label": label,
                # HOW THIS ROW APPLIES (BF-5): the badge rides the payload, derived from the
                # writer's own restart table -- the UI renders the server's answer instead of
                # restating it (a restated rule is a rule that drifts).
                "applies": _cc.apply_semantics(attr),
                "value": _redact(attr, value),
                # A secret is flagged so the UI can say WHY it shows no value, instead of leaving
                # the reader to wonder whether the field is broken.
                "secret": _is_secret(attr),
                # setting | env | derived | cluster -- so the UI can show that a blank is an
                # env-only key rather than a broken preference, and that a value is what the
                # CLUSTER is running (not what this process read at startup).
                "source": source,
                # The plain-language explanation, rendered as the row's "?" help. "" only when a
                # row was added without one, which a test fails on -- the explanation is part of
                # the row's contract, not a nice-to-have.
                "help": _SETTINGS_HELP.get(attr, ""),
            })
            # THE RETENTION ARITHMETIC, on both retention rows: the sentence, the free space,
            # the observed rate, the budget and whether the floor/cap bit. The UI renders this
            # instead of computing a number of its own.
            if retention_status is not None and attr in (
                    "data_retention_days", "data_retention_ratio"):
                out[-1]["retention"] = retention_status
        rows[key] = out
    return {"available": True, "reason": "", "groups": rows,
            "titles": {key: title for key, title, _ in _SETTINGS_GROUPS}}


def _staleness(newest: dict[str, str], interval_h: float,
               usable: dict[str, str] | None = None) -> list[dict]:
    """Per-detector age of the last retrain, and whether it exceeds the interval.

    Returns a list rather than a dict so the ORDER is stable for a chart legend, sorted stalest
    first -- the thing needing attention is at the top rather than wherever a dict happened to
    order it.

    A DETECTOR THAT HAS NEVER TRAINED IS STALE, with age None. Reporting it as fresh because
    there is no timestamp would be the same class of mistake as counting a never-trained
    detector as scheduled (see worker._oldest_trained_at): a missing measurement must not read
    as a healthy one.
    """
    from datetime import datetime

    known = ["Isolation Forest", "Gradient Boosting", "KNN distance", "LOF", "Adaptive Baseline"]
    rows: list[dict] = []
    last_usable = usable or {}
    for name in known:
        stamp = newest.get(name)
        age_h: float | None = None
        if stamp:
            try:
                when = datetime.fromisoformat(stamp)
                age_h = (utcnow() - as_aware(when)).total_seconds() / 3600
            except (ValueError, TypeError):
                age_h = None
        trained_ok = bool(stamp)
        is_usable = bool(last_usable.get(name))
        rows.append({
            "model": name,
            "last_trained": stamp or "",
            # THE LAST TIME THIS DETECTOR COULD ACTUALLY SCORE (GitHub #60). A training run
            # that completed into an artifact it cannot score with is still a training date; it is
            # not a usable one, and the panel must not call it current.
            "last_usable": last_usable.get(name, ""),
            "usable": is_usable,
            "age_h": round(age_h, 2) if age_h is not None else None,
            # Never trained, or older than the configured interval.
            "stale": age_h is None or age_h > interval_h,
            "never_trained": age_h is None,
            "trained": trained_ok,
        })
    # SORT: never-trained first (the most urgent state -- there is no model at all, not an old
    # one), then by age descending. The key is an explicit tuple rather than arithmetic on a
    # value that can be None, which is what made an earlier version raise TypeError.
    rows.sort(key=lambda r: (0 if r["never_trained"] else 1, -(r["age_h"] or 0.0)))
    return rows


def baselines_overview(client) -> dict:
    """The adaptive baseline, made visible.

    WHY THIS EXISTS: the per-host baselines train every cycle and persist to
    `baseline_history`, but nothing in the console showed them -- an operator could watch
    every other detector's training history and staleness while the one detector whose
    whole job is "what is normal for THIS host" had no surface at all, so "I have not
    seen it work" was exactly true: it worked and was invisible.

    Each panel is honest about its own failure: a store that cannot be read says why,
    rather than rendering as "no baselines", which on this surface would be
    indistinguishable from a trainer that died.
    """
    import json as _json

    out: dict = {"available": True}
    try:
        rows = client.query(
            "SELECT src_addr, avg_bytes, stddev_bytes, avg_packets, avg_unique_dsts, "
            "p95_bytes, p99_bytes, p999_bytes, window_hours, computed_at "
            "FROM weirvern.baseline_history "
            "ORDER BY computed_at DESC LIMIT 1 BY src_addr"
        ).result_rows
    except Exception as exc:  # noqa: BLE001 - a panel must not break the page
        return {"available": False, "reason": f"baseline history query failed: {exc}"}

    hosts: list[dict[str, Any]] = [{
        "src_addr": str(r[0]),
        "avg_bytes": float(r[1] or 0),
        "stddev_bytes": float(r[2] or 0),
        "avg_packets": float(r[3] or 0),
        "avg_unique_dsts": float(r[4] or 0),
        "p95_bytes": float(r[5] or 0),
        "p99_bytes": float(r[6] or 0),
        "p999_bytes": float(r[7] or 0),
        "window_hours": int(r[8] or 0),
        "computed_at": _iso(r[9]),
    } for r in rows]
    hosts.sort(key=lambda h: float(h["avg_bytes"]), reverse=True)
    out["hosts"] = hosts
    out["host_count"] = len(hosts)
    out["refreshed_at"] = hosts[0]["computed_at"] if hosts else None
    out["refreshed_age_s"] = _age_seconds(rows[0][9]) if rows else None

    # The BEHAVIOURAL baselines (Zeek) live in the in-memory artifact; their durable record
    # is the training metadata this detector writes after every refresh.
    out["behavioural_hosts"] = None
    out["fingerprint_hosts"] = None
    out["last_trained"] = None
    try:
        mrows = client.query(
            "SELECT argMax(metrics, trained_at) AS m, max(trained_at) AS t "
            "FROM weirvern.ml_models WHERE model_type = 'Adaptive Baseline'"
        ).result_rows
        if mrows and mrows[0][0]:
            m = _json.loads(mrows[0][0])
            out["behavioural_hosts"] = int(m.get("zeek_baselined_hosts") or 0)
            out["fingerprint_hosts"] = int(m.get("hosts_with_fp_history") or 0)
            out["last_trained"] = _iso(mrows[0][1])
    except Exception as exc:  # noqa: BLE001 - the card says so rather than guessing zero
        out["errors"] = {"training": str(exc)}

    # What it has actually FLAGGED -- "is it doing anything" answered with a count, not a
    # hope. Zero is reported as zero; a failed read says it failed.
    try:
        frows = client.query(
            "SELECT count() AS n, max(detected_at) AS last FROM weirvern.netflow_anomalies "
            "WHERE detected_at >= %(since)s AND detected_at <= %(until)s AND baseline_score > 0",
            parameters={**timewindow.w(24)},
        ).result_rows
        out["fired_24h"] = int(frows[0][0] or 0) if frows else 0
        out["last_fired"] = _iso(frows[0][1]) if frows and frows[0][1] else None
    except Exception as exc:  # noqa: BLE001
        out.setdefault("errors", {})["fired"] = str(exc)
        out["fired_24h"] = None
        out["last_fired"] = None
    return out


def _age_seconds(when) -> int | None:
    """Seconds since a datetimes.datetime, naive or aware -- None when it cannot be read."""
    try:
        return max(0, int(age_seconds(when)))
    except Exception:  # noqa: BLE001
        return None


def model_overview(client, hours: int = 72, settings=None) -> dict:
    """Everything the Models view needs, in one round trip per panel.

    WHY THIS IS NOT A SCATTER PLOT OF EVERY ANOMALY: a young deployment has very few
    anomalies (three, at the time of writing). A scatter of three points looks like a
    rendering failure, and padding it with synthetic rows would be worse -- an analyst
    cannot tell invented data from real. So each panel is built from data that is
    genuinely deep at any volume:

      * training history   -- one row per retrain (96 in the first 7 hours)
      * score distribution -- every score the models have produced, including the ones
                              below the alert threshold, which is what shows whether the
                              threshold sits in a sensible place
      * ensemble agreement -- which models fire together, from detected_by_models
      * feature deviations -- per-feature actual vs baseline, from feature_contributions

    Returns {"available": False, "reason": ...} rather than raising or returning empty
    structures, so the frontend can say WHY a panel is blank instead of showing nothing.
    """
    import json

    out: dict = {"available": True, "hours": hours}

    # 1. Training history: the models maturing. Sample counts grow as the window fills.
    try:
        rows = client.query(
            "SELECT model_type, trained_at, training_sample_count, current_weight, "
            "metrics FROM weirvern.ml_models "
            "WHERE trained_at >= %(since)s AND trained_at <= %(until)s "
            "ORDER BY trained_at",
            parameters={**timewindow.w(hours)},
        ).result_rows
    except Exception as exc:  # noqa: BLE001 - a panel must not break the page
        return {"available": False, "reason": f"training history query failed: {exc}"}

    hist: dict[str, list] = {}
    for mtype, trained_at, n, weight, metrics in rows:
        try:
            m = json.loads(metrics) if metrics else {}
        except (ValueError, TypeError):
            m = {}
        # A REFUSED FIT IS NOT A TRAINING RUN. It is recorded (so the Detectors table can say
        # `not trained: degenerate reference`) with `sample_count = 0` and no artifact. Plotting
        # it here would give a model that cannot score a line that looks like a retrain.
        if isinstance(m, dict) and m.get("refused"):
            continue
        hist.setdefault(mtype, []).append({
            "t": _iso(trained_at),
            "n": int(n or 0),
            "w": float(weight or 1.0),
            "metrics": m,
        })
    out["training_history"] = hist
    out["run_count"] = sum(len(v) for v in hist.values())

    # 1b. PER-DETECTOR STALENESS, because the training history alone could not show it.
    #
    # WHY THIS EXISTS. The original detectors went 16 hours without a
    # retrain against a 6-hour interval, and this view rendered that as three tidy lines with
    # plenty of points -- because it plotted run COUNT, not RECENCY. A model whose last retrain
    # was 16 hours ago looks identical to one retrained a minute ago if you only count runs.
    #
    # So each detector now carries when it last trained, how long ago that was in hours, and
    # whether that exceeds the configured interval. `stale` is computed HERE rather than in the
    # browser so every consumer cannot disagree about whether a model is overdue.
    # The interval comes from settings when the caller passes them, so the panel compares
    # against the SAME number the worker schedules on. Falling back to the documented default
    # keeps this callable from a test that has no settings rather than failing on it.
    try:
        interval_h = float(getattr(settings, "retrain_every_h", 6) or 6)
    except (TypeError, ValueError):
        interval_h = 6.0
    newest: dict[str, str] = {}
    for mtype, runs in hist.items():
        # `_iso` returns None for a NULL timestamp, and `max()` over a list containing None
        # raises TypeError against a str. A row with no trained_at is not evidence of a run at
        # all, so it is excluded rather than sorted -- measured: this crashed the whole Models
        # view with "'>' not supported between instances of 'NoneType' and 'NoneType'".
        stamps = [run["t"] for run in (runs or []) if run["t"]]
        if stamps:
            newest[mtype] = max(stamps)
    # WHICH RUNS WERE USABLE. Every detector that writes a row has produced something that can
    # score: a refused fit writes no row at all (cross-sectional train() returns False before
    # save()), and the Adaptive Baseline always produces a snapshot. The panel therefore reads the
    # run log directly rather than special-casing a model name.
    usable: dict[str, str] = {}
    for mtype, runs in hist.items():
        for run in runs or []:
            if run.get("t"):
                usable[mtype] = max(usable.get(mtype, ""), run["t"])
    out["retrain_interval_h"] = interval_h
    out["staleness"] = _staleness(newest, interval_h, usable)

    # 2. Score distribution across EVERY anomaly, including sub-threshold ones, so the
    #    threshold can be judged rather than assumed.
    try:
        rows = client.query(
            "SELECT anomaly_score, isolation_forest_score, gradient_boosting_score, "
            "baseline_score, model_agreement, detected_by_models, "
            "severity, primary_deviation_feature, deviation_magnitude, "
            "window_start, src_addr, feature_contributions "
            "FROM weirvern.netflow_anomalies "
            "WHERE detected_at >= %(since)s AND detected_at <= %(until)s "
            "ORDER BY detected_at DESC LIMIT 500",
            parameters={**timewindow.w(hours)},
        ).result_rows
    except Exception as exc:  # noqa: BLE001
        out["available"] = False
        out["reason"] = f"anomaly query failed: {exc}"
        return out

    MODELS = [
        ("isolation_forest_score", "Isolation Forest"),
        ("gradient_boosting_score", "Gradient Boosting"),
        ("baseline_score", "Adaptive Baseline"),
    ]
    # THE CHART IS THE ANOMALY TABLE'S COLUMNS. The removed density detector's column is gone from
    # the row (and is no longer written), and the cross-sectional pair has no netflow_anomalies
    # column at all, so the honest chart is the three per-model scores the table stores plus the
    # ensemble -- named from the payload, never from a list that could drift.
    scores: dict[str, list[float]] = {label: [] for _col, label in MODELS}
    scores["Ensemble"] = []
    points: list[dict] = []
    features: dict[str, dict[str, float]] = {}
    agreement: dict[str, int] = {}

    for r in rows:
        (score, ifs, gb, bl, agree, by_models, severity, primary,
         devmag, window, src, contrib) = r
        scores["Isolation Forest"].append(float(ifs or 0))
        scores["Gradient Boosting"].append(float(gb or 0))
        scores["Adaptive Baseline"].append(float(bl or 0))
        scores["Ensemble"].append(float(score or 0))
        points.append({
            "score": float(score or 0),
            "agreement": float(agree or 0),
            "severity": severity,
            "models": [m for m in (by_models or "").split(",") if m.strip()],
            "primary": primary or None,
            "magnitude": float(devmag or 0),
            "src_addr": src,
        })
        for name in points[-1]["models"]:
            agreement[name.strip()] = agreement.get(name.strip(), 0) + 1
        # Feature deviations, accumulated per feature so the heatmap shows which feature
        # the models keep flagging -- a per-host view would be empty at low volume.
        if contrib:
            try:
                parsed = json.loads(contrib)
            except (ValueError, TypeError):
                parsed = None
            if isinstance(parsed, dict):
                for fname, fv in parsed.items():
                    if not isinstance(fv, dict):
                        continue
                    z = fv.get("z")
                    if z is None:
                        continue
                    agg = features.setdefault(fname, {"z_sum": 0.0, "n": 0, "max_z": 0.0})
                    agg["z_sum"] += abs(float(z))
                    agg["n"] += 1
                    agg["max_z"] = max(agg["max_z"], abs(float(z)))

    out["scores"] = scores
    out["points"] = points
    out["model_counts"] = agreement
    out["feature_deviations"] = [
        {"feature": k, "mean_abs_z": (v["z_sum"] / v["n"]) if v["n"] else 0.0,
         "max_abs_z": v["max_z"], "n": v["n"]}
        for k, v in sorted(features.items())
    ]
    # Coverage is a separate fact from the bars: a deployment whose baseline has not retrained
    # carries only the volume contributions, and a reader must not mistake that for the model's
    # full input set. The denominator is the production vector, read from the same constant the
    # models use rather than hard-coded here.
    try:
        from weirvern.features import IF_FEATURES  # noqa: PLC0415 - keep status import-light

        model_inputs = len(IF_FEATURES)
    except Exception:  # noqa: BLE001 - the chart still renders; the denominator says unknown
        model_inputs = None
    out["feature_coverage"] = {
        "baseline_features": len(features),
        "model_inputs": model_inputs,
    }

    # THE SAMPLE IS NOT THE WINDOW. The points panel is capped at 500; the summary must not
    # inherit that cap. Read the window's severity counts separately, so a reader cannot
    # mistake "latest 500" for "all anomalies", and the UI can label the sample explicitly.
    try:
        window_counts = anomaly_severity_counts(client, hours=hours)
        out["severity_counts"] = window_counts
        window_total = sum(int(c.get("count") or 0) for c in (window_counts.get("counts") or []))
        out["anomaly_window"] = {
            "total": window_total if window_counts.get("available") else None,
            "sample": len(points),
            "sample_limit": 500,
        }
    except Exception as exc:  # noqa: BLE001 - the charts still render; the summary says unknown
        logger.warning("model window counts failed: %s", exc)
        out["severity_counts"] = {"available": False, "reason": str(exc)[:200], "counts": []}
        out["anomaly_window"] = {"total": None, "sample": len(points), "sample_limit": 500}

    # 5. NEAR MISSES (soc-2): windows that came close to the bar, or cleared it and were
    #    dropped by the agreement gate. These are the false-negative surface -- the evidence
    #    a tuning loop needs that the Anomalies view structurally cannot show (it lists only
    #    what was flagged). Degrades to an empty list with a reason rather than failing the
    #    whole view: on a deployment that has not re-run its schema job since this feature
    #    shipped, the table does not exist yet, and "the panel is blank because the table is
    #    new" is a different statement from "nothing nearly alerted".
    try:
        nm_rows = client.query(
            "SELECT window_start, window_end, src_addr, anomaly_score, threshold_used, "
            "reason, model_agreement, isolation_forest_score, gradient_boosting_score, "
            "baseline_score, detected_by_models "
            "FROM weirvern.near_misses FINAL "
            "WHERE window_start >= %(since)s AND window_start <= %(until)s "
            "ORDER BY anomaly_score DESC LIMIT 100",
            parameters={**timewindow.w(hours)},
        ).result_rows
        out["near_misses"] = [
            {"window_start": _iso(r[0]), "window_end": _iso(r[1]), "src_addr": r[2],
             "score": float(r[3] or 0), "threshold": float(r[4] or 0),
             "reason": r[5], "agreement": float(r[6] or 0),
             "models": [m for m in (r[11] or "").split(",") if m.strip()]}
            for r in nm_rows
        ]
        out["near_misses_available"] = True
    except Exception as exc:  # noqa: BLE001
        logger.debug("near_misses unavailable: %s", exc)
        out["near_misses"] = []
        out["near_misses_available"] = False
        out["near_misses_reason"] = (
            "the near-miss table has not been created on this deployment yet "
            "(it arrives with the schema job on the version that added it)"
        )
    return out


def _iso(value) -> str | None:
    """ISO timestamp for JSON, or None. Kept local so this module needs no new import."""
    if value is None:
        return None
    try:
        return value.isoformat()
    except AttributeError:
        return str(value)


def host_identity_view(client) -> dict:
    """Every host's identity verdict, with its evidence and the honest denominator.

    THE COVERAGE FIGURE IS NOT OPTIONAL, and it is why this returns a dict rather than a list.
    A list of 14 identified hosts says nothing about the 231 that were not identified, and a
    count on its own is a reassuring number that answers a different question than the one an
    analyst is asking. So the total seen travels beside the total classified.

    A read failure is reported as `available: False` with a reason, never as an empty list: an
    empty list is a legitimate answer meaning "no host has been identified yet", and the two must
    not look alike.
    """
    from weirvern.host_identity import IDENTITY_WINDOW_DAYS, coverage  # noqa: PLC0415

    try:
        rows = client.query(
            """
            SELECT host, mac, os, os_label, confidence, score, agreeing_sources,
                   signals, disagreement, ja4_structure, software_seen,
                   hostnames_seen, ja4_seen, updated_at
            FROM weirvern.host_identity FINAL
            ORDER BY (confidence = 'high') DESC, score DESC
            LIMIT 500
            """
        ).result_rows
    except Exception as exc:  # noqa: BLE001
        return {
            "available": False,
            "reason": f"cannot read host identity: {type(exc).__name__}: {str(exc)[:200]}",
            "hosts": [], "count": 0, "coverage": None,
        }

    hosts = []
    for (host, mac, os_name, os_label, conf, score, n_src, signals, disagree,
         ja4_values, software, hostnames, ja4_seen, updated) in rows:
        hosts.append({
            "host": str(host), "mac": str(mac or ""), "os": str(os_name),
            "os_label": str(os_label), "confidence": str(conf),
            "score": round(float(score or 0), 3),
            "agreeing_sources": int(n_src or 0),
            "signals": _parse_json(signals),
            "disagreement": _parse_json(disagree),
            "ja4_structure": _parse_json(ja4_values),
            "software_seen": _parse_json(software) or [],
            "hostnames_seen": _parse_json(hostnames) or [],
            "ja4_seen": _parse_json(ja4_seen) or [],
            "updated_at": _iso(updated),
            # VIA `_aware`, because ClickHouse returns timezone-AWARE datetimes and
            # `datetime.now()` is naive -- subtracting them raises TypeError inside the handler,
            # where the route's except converts it into `available: False`. The panel would have
            # reported "cannot read host identity" indefinitely while the data was perfectly
            # readable, and the cause would look like a database problem.
            #
            # `_aware` is used rather than a local fix because it already encodes the harder
            # lesson: the label must be LOCAL, not UTC. Relabelling local time as UTC produced
            # NEGATIVE ages, and `stale = age > threshold` means a negative age is never stale --
            # so a sensor dead for five minutes reported running. One helper, already tested.
            "age_s": ((datetime.datetime.now(datetime.UTC) - _aware(updated)).total_seconds()
                      if updated else None),
        })

    hosts, merged = collapse_identity_rows(hosts)

    try:
        cov = coverage(client)
    except Exception as exc:  # noqa: BLE001
        # Coverage unknown is NOT coverage zero. The panel must be able to say which.
        cov = {"available": False, "reason": str(exc)[:200]}
    return {
        "available": True,
        "window_days": IDENTITY_WINDOW_DAYS,
        # IDENTITY IS A CURRENT SNAPSHOT, NOT A WINDOWED READ (issue #63). The verdict table
        # is current state; its observation window is the classifier's own 7 days. Say so in
        # the payload so no client can send a window and mistake it for an answer.
        "window_independent": True,
        "snapshot": True,
        "window_note": (
            "current snapshot; derived from the last "
            f"{IDENTITY_WINDOW_DAYS} days of observations"
        ),
        "hosts": hosts,
        "count": len(hosts),
        # HOW MANY KEYS WERE FOLDED, named rather than silently deduped: the operator saw two
        # rows, and the surface should be able to say why there is now one.
        "merged": merged,
        "coverage": cov,
    }


def collapse_identity_rows(hosts: list[dict]) -> tuple[list[dict], int]:
    """Fold identity rows whose HOST differs only by case (QA-1-D2).

    MEASURED DEFECT: the store keyed one box twice -- `weirvern` and `Weirvern` -- because the
    hostname arrives from two sources with different capitalisation, and every row then offered
    its own Adopt. Two identities for one box is a truth lie: the operator cannot tell which name
    is real, and adopting either creates the fossil the other just left.

    The row with the stronger evidence wins (higher score, then more agreeing sources, then the
    newer observation). The losers' hostnames/software/JA4 are unioned into the winner so nothing
    observed is lost, their spellings are recorded as `aliases`, and the count of folded rows
    travels back so the caller can say so.
    """
    groups: dict[str, list[dict]] = {}
    for row in hosts:
        key = str(row.get("host") or "").strip().lower()
        groups.setdefault(key, []).append(row)

    out: list[dict] = []
    merged = 0
    for group in groups.values():
        if len(group) == 1:
            out.append(group[0])
            continue
        group.sort(key=lambda r: (float(r.get("score") or 0),
                                  int(r.get("agreeing_sources") or 0),
                                  str(r.get("updated_at") or "")), reverse=True)
        winner = dict(group[0])
        aliases = sorted({str(r.get("host")) for r in group if r.get("host")
                          and str(r.get("host")) != str(winner.get("host"))})
        for fname in ("hostnames_seen", "software_seen", "ja4_seen"):
            union: list = []
            for r in group:
                for v in (r.get(fname) or []):
                    if v not in union:
                        union.append(v)
            if union:
                winner[fname] = union
        winner["aliases"] = aliases
        winner["merged_from"] = len(group)
        merged += len(group) - 1
        out.append(winner)

    out.sort(key=lambda r: (str(r.get("confidence") or "") == "high",
                            float(r.get("score") or 0)), reverse=True)
    return out, merged


def _parse_json(value):
    """Parse a JSON-text column, returning None rather than raising on one bad row."""
    if not value:
        return None
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return None


def recent_anomalies(client, limit: int = 25, min_score: float = 0.5) -> list[tuple]:
    """Most recent anomalies for the UI. Returns [] on any failure."""
    try:
        return client.query(
            "SELECT detected_at, src_addr, anomaly_score, severity, detected_by_models "
            "FROM weirvern.netflow_anomalies WHERE anomaly_score >= %(s)s "
            "ORDER BY detected_at DESC LIMIT %(n)s",
            parameters={"s": min_score, "n": limit},
        ).result_rows
    except Exception as exc:  # noqa: BLE001
        logger.debug("recent_anomalies failed: %s", exc)
        return []


def top_talkers(client, hours: int = 24, limit: int = 10, *,
                filters: dict | None = None) -> dict:
    """Highest-volume talkers recently.

    QUERIES flows_aggregated, NOT flows. THE BUG: this used to read
    `sum(total_bytes), sum(flow_count)` from `weirvern.flows`, but those columns
    only exist on the AGGREGATED table. ClickHouse raised

        Code: 47. Unknown expression or identifier `total_bytes`

    and because this helper catches every exception and returns [] (deliberately,
    so a UI never crashes on a query error), the effect was an ALWAYS-EMPTY Top
    Talkers panel in the web GUI, with nothing logged at a level
    anyone would see. It never surfaced earlier because no test asserted the panel
    had content,    and an empty table looks like a quiet network.

    AN EMPTY LIST IS NOT A STATE (issue #13, 2026-10-16). The same defect the paragraph above
    describes once is what the `return []` failure paths kept alive: a failed talkers query
    rendered as "No talkers in this window." -- a broken read shown as a quiet network, with the
    failure only in the logs. This now returns the standard `{available, reason, points}` shape
    every sibling helper in soc.py uses, so the panel can say "Cannot draw this: <reason>."
    """
    from weirvern.admin.soc import flow_filter, flow_filter_is_raw  # noqa: PLC0415 -- one definition

    filt, fparams = flow_filter(filters)
    if flow_filter_is_raw(filters):
        # The aggregate has no proto/dst_port columns; with those filters active this panel
        # computes the same answer from the raw flows table (see soc.flow_filter). NOTE: no
        # local import of addressing here -- a function-local import makes the name local for
        # the WHOLE function and broke the aggregate path below it ("cannot access local
        # variable"), measured the same hour it was written.
        try:
            rows = client.query(
                "SELECT src_addr, sum(bytes) AS bytes, count() AS flows, "
                "uniqExact(dst_addr) AS dsts FROM weirvern.flows "
                "WHERE timestamp >= %(since)s AND timestamp <= %(until)s "
                "  AND " + addressing.sql_host("src_addr") + " " + filt +
                "GROUP BY src_addr ORDER BY bytes DESC LIMIT %(n)s",
                parameters={**timewindow.w(hours), "n": limit, **fparams},
            ).result_rows
            return {"available": True, "reason": "", "points": rows}
        except Exception as exc:  # noqa: BLE001
            logger.warning("top_talkers (filtered) failed: %s", exc)
            return {"available": False, "reason": f"the talkers query failed: {type(exc).__name__}",
                    "points": []}
    try:
        rows = client.query(
            "SELECT src_addr, sum(total_bytes) AS bytes, sum(flow_count) AS flows, "
            # max(), not uniqExact(): the aggregate table already stores the count
            # of distinct destinations PER WINDOW in unique_dst_ips, so summing
            # across windows would double-count a host that talks to the same
            # destination in every window. max() is the honest "how wide did this
            # host's fan-out get", which is the question the column answers.
            "max(unique_dst_ips) AS dsts FROM weirvern.flows_aggregated "
            "WHERE window_start >= %(since)s AND window_start <= %(until)s " + filt +
            # NOT EVERY ADDRESS THAT APPEARS IS A HOST (weirvern/addressing.py has the
            # measurement): ranking fe80::/ff02::/224.0.0.251 as talkers made the panel read
            # as broken on the first live segment. The count of what was left out is
            # reported separately by `noise_flows`, so the filter is stated, not silent.
            "  AND " + addressing.sql_host("src_addr") + " "
            "GROUP BY src_addr ORDER BY bytes DESC LIMIT %(n)s",
            parameters={**timewindow.w(hours), "n": limit, **fparams},
        ).result_rows
        return {"available": True, "reason": "", "points": rows}
    except Exception as exc:  # noqa: BLE001
        # WARNING rather than debug: an empty talkers panel is indistinguishable
        # from a silent network, so this failure needs to be visible.
        logger.warning("top_talkers failed: %s", exc)
        return {"available": False, "reason": f"the talkers query failed: {type(exc).__name__}",
                "points": []}


def noise_flows(client, hours: int = 24) -> dict:
    """How much recent traffic the host-only panels leave OUT, counted so it can be stated.

    Every panel that ranks hosts now filters non-host addresses (weirvern/addressing.py).
    A filter nobody can see is indistinguishable from data that was never there -- this
    project's named failure mode -- so the count rides in the payload beside the list.
    """
    try:
        rows = client.query(
            "SELECT count(), sum(total_bytes) FROM weirvern.flows_aggregated "
            "WHERE window_start >= %(since)s AND window_start <= %(until)s AND "
            + addressing.noise_sql("src_addr"),
            parameters={**timewindow.w(hours)},
        ).result_rows
        n, b = (rows[0] if rows else (0, 0))
        return {"available": True, "reason": "", "flows": int(n or 0), "bytes": int(b or 0)}
    except Exception as exc:  # noqa: BLE001
        logger.warning("noise_flows failed: %s", exc)
        return {"available": False,
                "reason": f"noise count query failed: {type(exc).__name__}",
                "flows": 0, "bytes": 0}


def anomalies_detailed(client, limit: int = 100, min_score: float = 0.0, *,
                       host: str = "", severity: str = "", model: str = "",
                       feature: str = "") -> list[dict]:
    """Anomalies WITH the explainability columns, as dicts.

    The GUI needs the WHY: which feature deviated, by how much,
    and per-feature contributions. Re-querying them per row would be N+1 queries
    from the browser.

    Dicts rather than tuples because the web layer serialises them directly and a
    positional tuple would silently misalign if a column is ever added.

    ── WHY A FAILURE NOW RAISES INSTEAD OF RETURNING [] ───────────────────────────────────────
    MEASURED DEFECT (found by triaging an independent audit finding, 2026-09-23). This function
    used to catch every exception, log it at DEBUG, and return an empty list. The web handler
    above it has a proper failure path -- `except Exception: return self._error(503, ...)` -- but
    it could never run, because this function never raised. So a database that was unreachable or
    a query that had been broken by a schema change produced HTTP 200 with an empty array, and the
    Anomalies view rendered its normal empty state.

    That is this project's named failure mode in its most consequential place: an operator looking
    at an empty triage queue on a deployment whose detection query is broken sees "nothing to
    review", which is a statement about the network rather than about the query. The log line
    exists, at DEBUG, which no deployment runs.

    The caller distinguishes the cases and says which one it is. `recent_anomalies` (the summary
    counter) keeps its lenient behaviour deliberately -- it is a badge on an overview page, and a
    badge that says "unavailable" is honest where an empty list is not; see its own docstring.
    """
    res = client.query(
        "SELECT detected_at, window_start, src_addr, anomaly_score, confidence, "
        "severity, detected_by_models, model_agreement, "
        "isolation_forest_score, gradient_boosting_score, baseline_score, "
        "primary_deviation_feature, primary_deviation_zscore, deviation_magnitude, "
        "feature_contributions, baseline_comparison, "
        "strong_families, severity_basis, network_scope "
        "FROM weirvern.netflow_anomalies WHERE anomaly_score >= %(s)s "
        # THE DASHBOARD-WIDE FILTER (the operator, 2026-10-16): a clicked host or severity is
        # answered BY THIS QUERY -- never by hiding rows the browser already received, which
        # would silently mis-report the total.
        + ("AND src_addr = %(host)s " if host else "")
        + ("AND severity = %(sev)s " if severity else "")
        # THE DETECTOR FILTER (US-5, the quiet-a-noisy-detector job): exact per-name match
        # against the comma-joined list -- `involved()`'s own semantics, so no detector name can
        # be shadowed by a longer name that contains it.
        + ("AND arrayExists(m -> trimBoth(m) = %(model)s, "
           "splitByChar(',', detected_by_models)) " if model else "")
        + ("AND primary_deviation_feature = %(feature)s " if feature else "")
        + "ORDER BY detected_at DESC LIMIT %(n)s",
        parameters={"s": min_score, "n": limit, **({"host": host} if host else {}),
                    **({"sev": severity} if severity else {}),
                    **({"model": model} if model else {}),
                    **({"feature": feature} if feature else {})},
    )
    cols = list(res.column_names)
    return [dict(zip(cols, row, strict=False)) for row in res.result_rows]


def reason_code(detected_by_models: str, feature: str = "") -> str:
    """A STABLE code for one verdict: the detectors' initials plus the measurement that moved.

    "IF+AB:bytes_z" -- stable for identical inputs, short enough for a table row, and
    greppable in a ticket. Detector names become initials (an all-caps name stays
    whole); an unnamed feature reads "score". Deduped, order preserved (the ensemble's order).
    """
    parts: list[str] = []
    for name in str(detected_by_models or "").split(","):
        clean = name.strip()
        if not clean:
            continue
        abbrev = clean if clean.isupper() else "".join(
            word[0].upper() for word in re.split(r"[^A-Za-z0-9]+", clean) if word)
        if abbrev and abbrev not in parts:
            parts.append(abbrev)
    det = "+".join(parts) or "?"
    feat = str(feature or "").strip() or "score"
    return f"{det}:{feat}"


def _episode_key(src: Any, window: Any) -> tuple[str, str]:
    """A stable lookup key across the JSON-serialised episode row and the raw evidence row."""
    if hasattr(window, "isoformat"):
        window = window.isoformat()
    return str(src or ""), str(window or "")


def _episode_evidence(client, rows: list[dict]) -> tuple[dict[tuple[str, str], dict], str | None]:
    """The measured evidence behind each episode's pageable window.

    The episode table deliberately does not duplicate the anomaly columns. The queue still has
    to answer "what moved", so this small batch read joins the episodes back to the anomaly
    window that earned the page. A failed read is returned as an explicit error: the queue must
    not call every episode evidence-free because one auxiliary query broke.
    """
    pairs = []
    for row in rows:
        window = row.get("page_window")
        if row.get("src_addr") and window is not None:
            pairs.append((str(row["src_addr"]), str(window)))
    if not pairs:
        return {}, None
    terms = []
    parameters = {}
    for i, (src, window) in enumerate(pairs):
        terms.append(f"(%(a{i})s, parseDateTime64BestEffort(%(w{i})s))")
        parameters[f"a{i}"] = src
        parameters[f"w{i}"] = window
    try:
        res = client.query(
            "SELECT src_addr, window_start, primary_deviation_feature, strong_families "
            "FROM weirvern.netflow_anomalies FINAL "
            "WHERE (src_addr, window_start) IN (" + ", ".join(terms) + ")",
            parameters=parameters,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("episode evidence read failed: %s", exc)
        return {}, f"episode evidence read failed: {type(exc).__name__}"
    names = list(res.column_names)
    out = {}
    for row in res.result_rows:
        item = dict(zip(names, row, strict=False))
        feature = str(item.get("primary_deviation_feature") or "").strip()
        try:
            strong = int(item.get("strong_families") or 0)
        except (TypeError, ValueError):
            strong = 0
        out[_episode_key(item.get("src_addr"), item.get("window_start"))] = {
            "primary_feature": feature,
            "strong_families": strong,
        }
    return out, None


def episodes_recent(client, *, hours: float = 24, limit: int = 100) -> dict:
    """The operator-facing incident view: one row per episode, not one per window.

    `occurrences` is how many anomaly windows the incident contains; `pageable` is the budget
    decision, not a detection score. A failed read is an unavailable state, never an empty
    queue.
    """
    try:
        result = client.query(
            "SELECT src_addr, episode_start, episode_end, first_detected, last_detected, "
            "occurrences, window_count, max_score, severity, severity_rank, role, "
            "page_window, pageable, page_reason, paged_at, updated_at "
            "FROM weirvern.alert_episodes FINAL "
            "WHERE last_detected >= %(since)s AND last_detected <= %(until)s "
            "AND page_reason != 'superseded' "
            "ORDER BY last_detected DESC LIMIT %(n)s",
            parameters={**timewindow.w(hours), "n": int(limit)},
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("episodes_recent failed: %s", exc)
        return {"available": False, "reason": f"the episode query failed: {type(exc).__name__}",
                "episodes": []}
    names = list(result.column_names)
    rows = []
    for row in result.result_rows:
        item = dict(zip(names, row, strict=False))
        for key in ("episode_start", "episode_end", "first_detected", "last_detected",
                    "page_window", "paged_at", "updated_at"):
            if item.get(key) is not None and hasattr(item[key], "isoformat"):
                item[key] = item[key].isoformat()
        rows.append(item)

    evidence, evidence_error = _episode_evidence(client, rows)
    incidents = []
    leads = []
    for item in rows:
        episode_key = _episode_key(item.get("src_addr"), item.get("page_window"))
        signal = evidence.get(episode_key, {})
        feature = str(signal.get("primary_feature") or "").strip()
        strong = int(signal.get("strong_families") or 0)
        item["primary_feature"] = feature
        item["strong_families"] = strong
        item["evidence_available"] = bool(signal) and evidence_error is None
        severe = str(item.get("severity") or "").lower() in {"high", "critical"}
        pageable = bool(item.get("pageable"))
        has_signal = bool(feature) or strong > 0
        if severe and pageable and has_signal:
            item["queue"] = "incident"
            item["queue_reason"] = "pageable high/critical with measured evidence"
            incidents.append(item)
        else:
            item["queue"] = "lead"
            if severe and not pageable:
                item["queue_reason"] = "high/critical but outside the page budget"
            elif severe and not has_signal:
                item["queue_reason"] = "model-only: no named feature or strong family"
            else:
                item["queue_reason"] = "low/medium observation"
            leads.append(item)
    return {
        "available": True,
        "reason": "",
        "episodes": rows,
        "incidents": incidents,
        "leads": leads,
        "counts": {
            "episodes": len(rows),
            "incidents": len(incidents),
            "leads": len(leads),
            "pageable": sum(1 for row in rows if row.get("pageable")),
        },
        **({"evidence_error": evidence_error} if evidence_error else {}),
    }


def anomalies_total_count(client, min_score: float = 0.0, *, hours: float = 24) -> int:
    """The UNFILTERED count under the same min-score -- the Y in "showing X of Y".

    Deliberately carries NONE of the page's filters (host/severity/model): its whole job is to
    say how many alerts exist before them, so a filtered list can state what it is a subset of.
    Raises like its neighbours: a failed read is the caller's to render, never a zero -- a "0"
    here would read as a quiet network rather than a broken query.
    """
    res = client.query(
        "SELECT count() FROM weirvern.netflow_anomalies "
        "WHERE anomaly_score >= %(s)s AND window_start >= %(since)s AND window_start <= %(until)s",
        parameters={"s": float(min_score), **timewindow.w(hours)},
    )
    return int(res.result_rows[0][0]) if res.result_rows else 0


def anomalies_grouped(client, limit: int = 100, min_score: float = 0.0, *,
                      host: str = "", severity: str = "", model: str = "",
                      feature: str = "", hours: float = 24) -> list[dict]:
    """One row per DISTINCT anomaly, with its occurrence count and its windows.

    The operator, 2026-10-16: "These are identical in anomalies. Add a count column instead of
    showing both. then when you click it it shows each time it happened." WHAT IDENTICAL MEANS,
    exactly: the same detection pass, host, score, severity, models and why. The WINDOW is what
    separates occurrences -- which is why the duplicated rows differed only there -- so the
    windows ride along, CAPPED at 50 per row while the count keeps the true total. Raises on
    failure, like anomalies_detailed: an empty list must mean "nothing", never "the query broke".
    """
    # THE GLOBAL TIME RANGE REACHES THE QUEUE TOO (GitHub #54). This builder used to read
    # every anomaly in the table regardless of the header's range, so the panel claimed a
    # window it never applied. `timewindow.w()` honours an absolute request range when one
    # is installed by the route; otherwise it is the last `hours` hours, like every peer.
    where = ["anomaly_score >= %(s)s",
             "window_start >= %(since)s AND window_start <= %(until)s"]
    params: dict = {"s": float(min_score), "n": int(limit), **timewindow.w(hours)}
    if host:
        where.append("src_addr = %(host)s")
        params["host"] = str(host)
    if severity:
        # THE FILTER SPEAKS THE SAME BAND VOCABULARY AS THE CHIP. The Alerts list now labels
        # model rows high/medium/low, and the criticality tiles filter that label; a raw
        # `severity = 'high'` would hide the critical rows the high band includes. An explicit
        # ensemble severity (critical, or any older caller) still filters exactly.
        band = str(severity).strip().lower()
        if band == "high":
            where.append("severity IN ('critical', 'high')")
        elif band in ("medium", "low"):
            where.append("severity = %(sev)s")
            params["sev"] = band
        elif band == "unclassified":
            where.append("(severity IS NULL OR severity NOT IN ('critical', 'high', 'medium', 'low'))")
        else:
            where.append("severity = %(sev)s")
            params["sev"] = str(severity)
    if model:
        # Same exact-name semantics as anomalies_detailed (see its note).
        where.append("arrayExists(m -> trimBoth(m) = %(model)s, "
                     "splitByChar(',', detected_by_models))")
        params["model"] = str(model)
    if feature:
        # The measurement the model named as primary. Exact, because a feature name is an
        # identity here; a substring would let total_bytes match total_bytes_out.
        where.append("primary_deviation_feature = %(feature)s")
        params["feature"] = str(feature)
    result = client.query(
        # COUNT OCCURRENCES, NOT DETECTION PASSES (operator, 2026-10-21: "These are almost
        # exactly the same. The count should go up"). `detected_at` used to be in the GROUP BY,
        # so the same host/score/severity/models/why seen by two sweeps produced two rows with
        # count 1 each -- the duplicate the count column exists to prevent. It is now the
        # headline timestamp only: MAX(detected_at), never a grouping key. `uniqExact(window_start)`
        # counts the windows that actually occurred, so re-seeing one window cannot inflate it.
        "SELECT max(detected_at) AS detected_at, src_addr, anomaly_score, "
        "max(confidence) AS confidence, severity, detected_by_models, "
        "max(model_agreement) AS model_agreement, max(isolation_forest_score) AS isolation_forest_score, "
        "max(gradient_boosting_score) AS gradient_boosting_score, "
        "max(baseline_score) AS baseline_score, "
        "primary_deviation_feature, max(primary_deviation_zscore) AS primary_deviation_zscore, "
        "max(deviation_magnitude) AS deviation_magnitude, "
        "any(feature_contributions) AS feature_contributions, baseline_comparison, "
        "max(strong_families) AS strong_families, any(severity_basis) AS severity_basis, "
        "any(network_scope) AS network_scope, "
        "uniqExact(window_start) AS n, arraySlice(arraySort(groupUniqArray(window_start)), 1, 50) AS windows "
        "FROM weirvern.netflow_anomalies WHERE " + " AND ".join(where) + " "
        # THE IDENTITY IS WHAT THE OPERATOR READS, NOT EVERY SCORE'S LAST DECIMAL. The old
        # GROUP BY included each detector's score, confidence and the per-feature z values, so
        # the same visible verdict differed only by a 0.0005 model score and could never fold.
        # Group by the row's visible identity; carry the per-model detail as MAX for display.
        "GROUP BY src_addr, anomaly_score, severity, detected_by_models, "
        "primary_deviation_feature, baseline_comparison "
        # CRITICALITY FIRST, THEN RECENCY -- the ordering the ripple list uses. The band is
        # derived from `severity` with the same fold as weirvern.criticality.corroboration_band;
        # it is repeated in SQL (rather than sorting the limited result in Python) so a LIMIT
        # can never drop a high row in favour of newer low ones.
        "ORDER BY multiIf(severity IN ('critical', 'high'), 3, severity = 'medium', 2, "
        "severity = 'low', 1, 0) DESC, detected_at DESC LIMIT %(n)s",
        parameters=params,
    )
    names = list(result.column_names)
    rows: list[dict] = []
    for r in result.result_rows:
        row = dict(zip(names, r, strict=False))
        row["windows"] = [w.isoformat() if hasattr(w, "isoformat") else str(w)
                          for w in (row.get("windows") or [])]
        # The newest window headlines the row; the rest live in the expansion.
        row["window_start"] = row["windows"][-1] if row["windows"] else None
        row["n"] = int(row.get("n") or 1)
        # US-9: every alert carries a STABLE reason code -- derived from fields in the GROUP BY,
        # so identical verdicts always read identically.
        row["reason_code"] = reason_code(str(row.get("detected_by_models") or ""),
                                         str(row.get("primary_deviation_feature") or ""))
        rows.append(row)
    return rows


def attach_group_reviews(rows: list[dict], idx: dict[tuple, dict], error: str | None,
                         covered_since=None) -> list[dict]:
    """Per-window review state for grouped anomalies, plus the group's own summary.

    The review index is keyed (window_start, host) -- per OCCURRENCE -- so a group is reviewed
    when every window in it is, and `unreviewed_n` counts the ones that are not. The same
    window-coverage rule as attach_reviews: a window older than the index is UNKNOWABLE, not
    unreviewed. On a read failure every window is marked REVIEW_UNAVAILABLE -- a state we could
    not read must not masquerade as work not done.
    """
    for row in rows:
        wins: list[dict] = []
        unreviewed = 0
        for stamp in row.get("windows") or []:
            when = _parse_stamp(stamp)
            entry = None if error else (idx.get((when, row.get("src_addr"))) if when else None)
            state, note = "", ""
            if error:
                state = REVIEW_UNAVAILABLE
                note = "review state is unavailable (has the schema job run since this feature deployed?)"
            elif entry:
                state = str(entry.get("state") or "")
                note = str(entry.get("note") or "")
            else:
                bound = covered_since
                if bound is not None and bound.tzinfo is not None:
                    bound = bound.replace(tzinfo=None)   # naive-to-naive; see attach_reviews
                if bound is not None and when is not None and when < bound:
                    # Unknowable, not unreviewed -- the same sentence attach_reviews uses.
                    state = REVIEW_UNAVAILABLE
                    note = ("older than the review history this view reads, so a review may "
                            "exist without being shown here")
            if state == "":
                unreviewed += 1
            # reviewed_at rides along so the per-occurrence chip can say WHEN, the same
            # sentence the row-level chip shows; without it every restored occurrence
            # would read "not reviewed yet" while it plainly was (issue #20).
            wins.append({"window": stamp, "review_state": state, "review_note": note,
                         "reviewed_at": (entry.get("reviewed_at") if entry else None)})
        row["windows"] = wins
        row["unreviewed_n"] = int(unreviewed)
        newest = wins[-1] if wins else {}
        row["review_state"] = str(newest.get("review_state") or "")
        row["review_note"] = str(newest.get("review_note") or "")
        _attach_ownership(row)
    return rows


def anomaly_severity_counts(client, *, min_score: float = 0.0, host: str = "",
                            feature: str = "", hours: float = 24) -> dict:
    """How many anomalies carry each severity, under the page's current filters.

    THE SEVERITY FILTER IS DELIBERATELY NOT APPLIED. These counts are the tiles an operator
    clicks to SET that filter; a counts query that consumed its own output would collapse to a
    single tile the moment one is on, and switching severity would become a two-click dance with
    the answer hidden. Min-score and host ARE applied -- they are the questions the tiles answer
    ("of what this page is showing, how much is high"). A failed read is a state, not a zero.
    """
    where = ["anomaly_score >= %(s)s",
             "window_start >= %(since)s AND window_start <= %(until)s"]
    params: dict = {"s": float(min_score), **timewindow.w(hours)}
    if host:
        where.append("src_addr = %(host)s")
        params["host"] = str(host)
    if feature:
        where.append("primary_deviation_feature = %(feature)s")
        params["feature"] = str(feature)
    try:
        rows = client.query(
            "SELECT severity, count() AS n FROM weirvern.netflow_anomalies WHERE "
            + " AND ".join(where) + " GROUP BY severity ORDER BY n DESC",
            parameters=params,
        ).result_rows
    except Exception as exc:  # noqa: BLE001
        logger.warning("severity counts failed: %s", exc)
        return {"available": False, "reason": f"severity counts failed: {type(exc).__name__}",
                "counts": []}
    return {"available": True, "reason": "", "counts": [
        {"severity": str(r[0] or "unknown"), "count": int(r[1] or 0)} for r in rows]}


def host_detail(client, src_addr: str, hours: int = 24) -> dict:
    """Everything the host drill-down shows for ONE address.

    Deliberately one function returning one dict rather than several endpoints:
    the browser renders the whole page from a single response, so a partial failure
    yields a page with an explicit null section instead of a half-loaded view.

    Every sub-query is individually guarded. A missing Zeek table (the sensor may
    not be enabled on a given deployment) must degrade that SECTION, not fail the
    whole drill-down.
    """
    out: dict = {
        "src_addr": src_addr, "hours": hours,
        "totals": None, "top_destinations": [], "top_ports": [],
        "timeline": [], "anomalies": [], "zeek_services": [],
        "dns_queries": [], "zeek_timeline": [], "zeek_peers": [],
    }

    def _q(sql: str, params: dict, key: str, cast: Callable = list) -> None:
        try:
            res = client.query(sql, parameters=params)
            out[key] = cast(res.result_rows)
        except Exception as exc:  # noqa: BLE001
            # WARNING and recorded in the payload, not debug. Two real bugs lived
            # behind this handler (a wrong table and a wrong column name), and in
            # both cases the only symptom was an empty panel in the UI -- which is
            # indistinguishable from a host with no activity. An operator needs to
            # be able to tell "nothing here" from "the query is broken".
            logger.warning("host_detail %s failed: %s", key, exc)
            out.setdefault("_errors", {})[key] = str(exc)[:200]

    base = {"a": src_addr, **timewindow.w(hours)}

    _q(
        "SELECT sum(bytes), sum(packets), count(), uniqExact(dst_addr), "
        "uniqExact(dst_port), min(time_flow_start), max(time_flow_start) "
        "FROM weirvern.flows WHERE src_addr = %(a)s "
        "AND time_flow_start >= %(since)s AND time_flow_start <= %(until)s",
        base, "totals", lambda rows: rows[0] if rows else None,
    )
    _q(
        "SELECT dst_addr, sum(bytes) AS bytes, count() AS flows, uniqExact(dst_port) AS ports "
        "FROM weirvern.flows WHERE src_addr = %(a)s "
        "AND time_flow_start >= %(since)s AND time_flow_start <= %(until)s "
        "GROUP BY dst_addr ORDER BY bytes DESC LIMIT 15",
        base, "top_destinations",
    )
    _q(
        "SELECT dst_port, proto, sum(bytes) AS bytes, count() AS flows "
        "FROM weirvern.flows WHERE src_addr = %(a)s "
        "AND time_flow_start >= %(since)s AND time_flow_start <= %(until)s "
        "GROUP BY dst_port, proto ORDER BY flows DESC LIMIT 15",
        base, "top_ports",
    )
    # Hourly buckets, so the sparkline has a shape even for a quiet host. Empty
    # buckets are filled in Python rather than with ClickHouse's WITH FILL, which
    # is easier to reason about and keeps the query portable.
    _q(
        "SELECT toStartOfHour(time_flow_start) AS hr, sum(bytes) AS bytes, count() AS flows "
        "FROM weirvern.flows WHERE src_addr = %(a)s "
        "AND time_flow_start >= %(since)s AND time_flow_start <= %(until)s GROUP BY hr ORDER BY hr",
        base, "timeline",
    )
    _q(
        "SELECT detected_at, window_start, anomaly_score, severity, detected_by_models, "
        "primary_deviation_feature, baseline_comparison "
        "FROM weirvern.netflow_anomalies WHERE src_addr = %(a)s "
        "AND detected_at >= %(since)s AND detected_at <= %(until)s "
        "ORDER BY detected_at DESC LIMIT 50",
        base, "anomalies",
    )
    # Zeek enrichment, if that sensor is running. Absence is normal, not an error.
    # DNS, per host (the query names this host asked). Separate table and separate guard:
    # a host can have NetFlow and no DNS, and a missing Zeek DNS log must not empty the rest.
    _q(
        "SELECT query, qtype, count() AS asks, uniqExact(dst_addr) AS resolvers "
        "FROM weirvern.zeek_dns WHERE src_addr = %(a)s "
        "AND ts >= %(since)s AND ts <= %(until)s AND query != '' "
        "GROUP BY query, qtype ORDER BY asks DESC LIMIT 20",
        base, "dns_queries",
    )
    _q(
        "SELECT toStartOfHour(ts) AS hr, count() AS conns, "
        "sum(orig_bytes + resp_bytes) AS bytes "
        "FROM weirvern.zeek_conn WHERE src_addr = %(a)s "
        "AND ts >= %(since)s AND ts <= %(until)s GROUP BY hr ORDER BY hr",
        base, "zeek_timeline",
    )
    _q(
        "SELECT dst_addr, count() AS conns, sum(orig_bytes + resp_bytes) AS bytes, "
        "groupUniqArray(service) AS services FROM weirvern.zeek_conn "
        "WHERE src_addr = %(a)s AND ts >= %(since)s AND ts <= %(until)s "
        "GROUP BY dst_addr ORDER BY bytes DESC LIMIT 12",
        base, "zeek_peers",
    )
    _q(
        "SELECT service, count() AS conns, sum(orig_bytes + resp_bytes) AS bytes "
        # src_addr, NOT id_orig_h. THE BUG: the schema normalizes Zeek's
        # `id_orig_h` to `src_addr` at ingest so the Zeek and NetFlow tables share a
        # join column, but this query kept the raw Zeek field name. ClickHouse
        # raised `Code: 47. Unknown expression or identifier id_orig_h` and the
        # surrounding try/except returned [] -- so the drill-down's Zeek Services
        # panel was empty for every host, including hosts with hundreds of logged
        # connections. Verified against the live database: src_addr returns 483
        # rows for one host where id_orig_h raises.
        "FROM weirvern.zeek_conn WHERE src_addr = %(a)s "
        "AND ts >= %(since)s AND ts <= %(until)s AND service IS NOT NULL AND service != '' "
        "GROUP BY service ORDER BY conns DESC LIMIT 12",
        base, "zeek_services",
    )
    # EXTERNAL EXPOSURE: peers are dimensions of THIS monitored endpoint, not hosts of their
    # own. The host page needs the same reading the Network coverage card shows; a click on an
    # external peer is useful only if the local endpoint's inbound/outbound shape is visible.
    try:
        from weirvern import external  # noqa: PLC0415

        out["external"] = external.host_overview(client, src_addr, hours=hours)
    except Exception as exc:  # noqa: BLE001
        logger.warning("host external exposure failed: %s", exc)
        out["external"] = {"available": False, "reason": f"{type(exc).__name__}: {str(exc)[:120]}",
                           "observed_only": True}
    return out



def incident_detail(client, src_addr: str, episode_start: str, settings=None) -> dict:
    """One incident object: actor, asset, window, evidence, families, provenance and review.

    `episode_start` may be any timestamp inside the episode; the episode layer answers "which
    windows", this answers "why this one" without asking the analyst to join five tables by hand.
    Every optional read is named when it fails; a missing role or model version is `unknown`,
    never an empty success.
    """
    try:
        res = client.query(
            "SELECT src_addr, episode_start, episode_end, first_detected, last_detected, "
            "occurrences, window_count, max_score, severity, severity_rank, role, page_window, "
            "pageable, page_reason, paged_at "
            "FROM weirvern.alert_episodes FINAL "
            "WHERE src_addr = %(a)s "
            "AND episode_start <= parseDateTime64BestEffort(%(s)s) "
            "AND episode_end >= parseDateTime64BestEffort(%(s)s) "
            "AND page_reason != 'superseded' "
            "ORDER BY episode_start DESC LIMIT 1",
            parameters={"a": src_addr, "s": episode_start},
        )
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "reason": f"episode read failed: {type(exc).__name__}",
                "incident": None}
    if not res.result_rows:
        return {"available": False, "reason": "no incident at that host and start",
                "incident": None}
    names = list(res.column_names)
    episode = dict(zip(names, res.result_rows[0], strict=False))
    page_window = episode.get("page_window")

    # Asset context. An unknown role is a fact, not a default.
    asset: dict = {"host": src_addr, "role": "unknown", "scope": "unknown"}
    try:
        role_rows = client.query(
            "SELECT role, scope FROM weirvern.host_roles FINAL WHERE host = %(a)s LIMIT 1",
            parameters={"a": src_addr},
        ).result_rows
        if role_rows:
            asset.update({"role": role_rows[0][0] or "unknown",
                          "scope": role_rows[0][1] or "unknown"})
    except Exception as exc:  # noqa: BLE001
        asset["error"] = f"role read failed: {type(exc).__name__}"

    # The raw evidence is the same pivot the existing evidence page reads.
    evidence: dict = {}
    evidence_error = None
    try:
        evidence = alert_evidence(client, src_addr, str(page_window))
        evidence_error = (evidence.get("_errors") or None)
    except Exception as exc:  # noqa: BLE001
        evidence_error = {"evidence": f"{type(exc).__name__}: {str(exc)[:160]}"}

    anomaly = evidence.get("anomaly") or {}
    families = anomaly.get("strong_families", [])
    if isinstance(families, str):
        families = [part.strip() for part in families.split(",") if part.strip()]
    coverage = {
        "flows": len(evidence.get("flows") or []),
        "zeek_conn": len(evidence.get("zeek_conn") or []),
        "zeek_dns": len(evidence.get("zeek_dns") or []),
        "zeek_ssl": len(evidence.get("zeek_ssl") or []),
        "notice": len(evidence.get("notice") or []),
    }

    model_versions: list[str] = []
    try:
        versions = client.query(
            "SELECT DISTINCT model_version FROM weirvern.ml_window_scores "
            "WHERE src_addr = %(a)s AND window_start = parseDateTimeBestEffort(%(w)s)",
            parameters={"a": src_addr, "w": str(page_window)},
        ).result_rows
        model_versions = sorted(str(row[0]) for row in versions if row and row[0])
    except Exception as exc:  # noqa: BLE001
        evidence_error = dict(evidence_error or {})
        evidence_error["model_versions"] = f"{type(exc).__name__}: {str(exc)[:120]}"

    review = {"state": "", "note": "", "reviewed_at": None, "reviewed_by": "",
              "expires_at": None}
    try:
        review_rows = client.query(
            "SELECT state, note, reviewed_at, reviewed_by FROM weirvern.alert_reviews FINAL "
            "WHERE src_addr = %(a)s AND window_start = parseDateTime64BestEffort(%(w)s) LIMIT 1",
            parameters={"a": src_addr, "w": str(page_window)},
        ).result_rows
        if review_rows:
            state, note, reviewed_at, reviewed_by = review_rows[0]
            review.update({"state": state or "", "note": note or "",
                           "reviewed_at": reviewed_at, "reviewed_by": reviewed_by or ""})
        review["expires_at"] = (episode["episode_start"] + datetime.timedelta(days=30))
    except Exception as exc:  # noqa: BLE001
        review["error"] = f"review read failed: {type(exc).__name__}"

    return {
        "available": True,
        "reason": "",
        "incident": {
            "actor": src_addr,
            "asset": asset,
            "window": {"start": episode.get("episode_start"), "end": episode.get("episode_end")},
            "occurrences": int(episode.get("occurrences") or 0),
            "severity": episode.get("severity") or "",
            "max_score": float(episode.get("max_score") or 0.0),
            "families": families,
            "source_coverage": coverage,
            "model_versions": model_versions,
            "pageable": bool(episode.get("pageable")),
            "page_reason": episode.get("page_reason") or "",
            "paged_at": episode.get("paged_at"),
            "page_window": page_window,
            "evidence": evidence,
            "review": review,
        },
        "evidence_error": evidence_error,
    }


SOURCE_FRESHNESS_SECONDS = 900
SOURCE_CLOCK_SKEW_SECONDS = 120


def classify_source(count: int | None, age_s: float | None) -> dict:
    """Turn one source's row count and age into a word the operator can act on.

    An absent source is not a clean source. `not measured` covers a table that returned no row
    (including a read failure); `failed` covers a future timestamp, which is a clock fault, not
    freshness. The evidence page renders these words verbatim instead of turning them into zero.
    """
    if count is None:
        return {"state": "unknown", "reason": "the source could not be read", "age_s": None}
    if int(count) <= 0:
        return {"state": "not measured", "reason": "no records in the source", "age_s": None}
    if age_s is None:
        return {"state": "unknown", "reason": "the source has rows but no readable age",
                "age_s": None}
    if age_s < -SOURCE_CLOCK_SKEW_SECONDS:
        return {"state": "failed", "reason": "newest record is in the future (clock fault)",
                "age_s": round(float(age_s), 1)}
    if age_s > SOURCE_FRESHNESS_SECONDS:
        return {"state": "stale", "reason": f"newest record is {_human_age(age_s)} old",
                "age_s": round(float(age_s), 1)}
    return {"state": "fresh", "reason": f"newest record is {_human_age(age_s)} old",
            "age_s": round(float(age_s), 1)}


def source_freshness(client) -> dict:
    """The age of every raw source the evidence page reads, measured at the source.

    The page already says which model fired; this says whether the inputs behind it were
    arriving. A source that cannot be read or has no rows is `not measured`, never fresh.
    """
    sources = {
        "flows": ("weirvern.flows", "time_flow_start"),
        "zeek_conn": ("weirvern.zeek_conn", "ts"),
        "zeek_ssl": ("weirvern.zeek_ssl", "ts"),
        "zeek_dns": ("weirvern.zeek_dns", "ts"),
        "zeek_notice": ("weirvern.zeek_notice", "ts"),
    }
    out: dict[str, dict] = {}
    for name, (table, column) in sources.items():
        try:
            # max() only: a full count() on a billion-row flow table is a scan this page cannot
            # afford. An empty table returns the epoch, which is `not measured`, not "56 years
            # stale"; a real timestamp carries its own age.
            rows = client.query(
                f"SELECT max({column}), dateDiff('second', max({column}), now()) FROM {table}"
            ).result_rows
            newest, age = (rows[0][0], rows[0][1]) if rows else (None, None)
            has_rows = newest is not None and getattr(newest, "year", 1970) > 1970
            out[name] = classify_source(1 if has_rows else 0, age if has_rows else None)
        except Exception as exc:  # noqa: BLE001
            logger.warning("source freshness %s failed: %s", name, exc)
            out[name] = {"state": "unknown", "reason": "the source could not be read",
                         "age_s": None}
    return out


def _window_floor(value):
    """A window bound at whole-second precision, as a string ClickHouse can parse.

    WHY THIS EXISTS. The stored window can carry microseconds: the demo seed stamps `now()`, so
    an anomaly's window_start reads 2026-12-07T16:52:31.982000. Binding that string against a
    DateTime column made ClickHouse 26.8 refuse the whole evidence query with TYPE_MISMATCH
    ("cannot convert ... to DateTime"), and the page then rendered as an empty window rather than
    an error. Flooring is also the honest bound: a lower bound of :31.982 excludes the first .982
    seconds of its own bucket, and ClickHouse's DateTime columns hold whole seconds.
    """
    if isinstance(value, datetime.datetime):
        return value.replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S")
    text = str(value or "").strip()
    if not text:
        return text
    try:
        parsed = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text
    return parsed.replace(microsecond=0, tzinfo=None).strftime("%Y-%m-%d %H:%M:%S")


def alert_evidence(client, src_addr: str, window_start: str,
                   window_end: str | None = None) -> dict:
    """The RAW records behind one alert -- the actual pivot.

    WHY THIS EXISTS SEPARATELY FROM host_detail: host_detail answers "what has this
    host done in the last N hours", which is an AGGREGATE. An analyst who sees a
    detection needs the opposite: the specific flows and Zeek sessions inside the
    detection's own window that produced that verdict. The anomaly row already
    carries window_start/window_end; nothing read them before, so the one question
    worth asking -- "show me the evidence" -- was unanswerable.

    Bounds are [window_start, window_end] inclusive on both ends. The end defaults to
    the start plus a small epsilon rather than now(), because a detection window is a
    fixed bucket (5 minutes by default) and widening it to now() would drag in
    unrelated later traffic and misrepresent what the model actually saw.
    """
    out: dict = {
        "src_addr": src_addr,
        "window_start": None, "window_end": None,
        "flows": [], "zeek_conn": [], "zeek_dns": [], "notice": [], "zeek_ssl": [],
        "flow_summary": None,
    }

    def _q(sql: str, params: dict, key: str, cast: Callable = list) -> None:
        try:
            res = client.query(sql, parameters=params)
            out[key] = cast(res.result_rows)
        except Exception as exc:  # noqa: BLE001
            logger.warning("alert_evidence %s failed: %s", key, exc)
            out.setdefault("_errors", {})[key] = str(exc)[:200]

    # Resolve the window. Accept an ISO string from the browser; fall back to the
    # stored window if the caller only supplies an address.
    try:
        res = client.query(
            "SELECT window_start, window_end, anomaly_score, severity, "
            "detected_by_models, baseline_comparison, primary_deviation_feature, "
            "primary_deviation_zscore, feature_contributions, "
            # THE TUPLE IS POSITIONAL. Keep this SELECT and the row[n] mapping in lockstep.
            "strong_families, severity_basis "
            "FROM weirvern.netflow_anomalies WHERE src_addr = %(a)s "
            # THE CALLER MAY PASS EITHER AN HOUR START OR THE DETECTION INSTANT. The ripple sheet
            # passed the hour, and the tool passes `detected_at`, which sits seconds AFTER the
            # window start. Matching the first window at or after the instant skipped the very
            # window the detection came from, so the bundle came back empty while every source was
            # fresh (measured 2026-12-07). Matching on the END covers both: an instant inside a
            # window selects that window, and an instant before the next window selects the next.
            "AND window_end >= parseDateTime64BestEffort(%(w)s) "
            "ORDER BY window_start ASC LIMIT 1",
            parameters={"a": src_addr, "w": window_start},
        )
        if res.result_rows:
            row = res.result_rows[0]
            out["window_start"] = row[0]
            out["window_end"] = row[1]
            out["anomaly"] = {
                "anomaly_score": row[2], "severity": row[3],
                "detected_by_models": row[4], "baseline_comparison": row[5],
                "primary_deviation_feature": row[6],
                "primary_deviation_zscore": row[7],
                "feature_contributions": row[8],
                "strong_families": row[9], "severity_basis": row[10],
            }
    except Exception as exc:  # noqa: BLE001
        logger.warning("alert_evidence window lookup failed: %s", exc)
        out.setdefault("_errors", {})["anomaly"] = str(exc)[:200]

    # ── THE DECISION TRAIL BELONGS ON THE EVIDENCE PAGE (US-D1) ────────────────────────────────
    # The chain reads observed -> detected -> explained -> ruled -> done, and the last two stages
    # are the review store's. Without this merge the page could show the measurement behind an
    # alert but never whether anyone had ruled on it -- so "nobody has looked" and "this was
    # accepted three days ago" rendered identically.
    if out.get("anomaly") is not None:
        try:
            idx, rev_err, covered_since = review_index(client)
            probe = dict(out["anomaly"])
            probe["window_start"] = out.get("window_start")
            probe["src_addr"] = src_addr
            attach_reviews([probe], idx, rev_err, covered_since=covered_since)
            out["anomaly"]["review_state"] = probe.get("review_state", "")
            out["anomaly"]["review_note"] = probe.get("review_note", "")
        except Exception as exc:  # noqa: BLE001
            # A failed review read is "unavailable", never "unreviewed": the chain must not
            # claim nobody has ruled when the ruling simply could not be read.
            logger.warning("alert_evidence review lookup failed: %s", exc)
            out["anomaly"]["review_state"] = REVIEW_UNAVAILABLE
            out["anomaly"]["review_note"] = ""
            out.setdefault("_errors", {})["review"] = str(exc)[:200]

    ws = out["window_start"]
    we = out["window_end"]
    if ws is None:
        # No stored window (bad address, or the alert aged out of the TTL). Derive
        # one from the caller's timestamp so the pivot still returns something
        # useful rather than an empty page.
        ws, we = window_start, window_end or window_start
    ws = _window_floor(ws)

    params = {"a": src_addr, "ws": ws, "we": we}

    # THE EVIDENCE. Raw flows, not aggregates -- these are the records the model
    # scored. Duration is computed from the start/end timestamps because `flows` has
    # no duration column (the real columns are time_flow_start and time_flow_end).
    _q(
        "SELECT time_flow_start, dst_addr, dst_port, proto, bytes, packets, "
        "round(dateDiff('millisecond', time_flow_start, time_flow_end), 1) AS duration_ms "
        "FROM weirvern.flows WHERE src_addr = %(a)s "
        "AND time_flow_start >= parseDateTime64BestEffort(%(ws)s) "
        "AND time_flow_start <= parseDateTime64BestEffort(%(we)s) "
        "ORDER BY bytes DESC LIMIT 200",
        params, "flows",
    )
    _q(
        "SELECT sum(bytes), sum(packets), count(), uniqExact(dst_addr), "
        "uniqExact(dst_port), min(time_flow_start), max(time_flow_start) "
        "FROM weirvern.flows WHERE src_addr = %(a)s "
        "AND time_flow_start >= parseDateTime64BestEffort(%(ws)s) "
        "AND time_flow_start <= parseDateTime64BestEffort(%(we)s)",
        params, "flow_summary", lambda rows: rows[0] if rows else None,
    )
    # Zeek sessions in the same window -- the L7 view of the same traffic.
    _q(
        "SELECT ts, dst_addr, dst_port, proto, service, duration, orig_bytes, "
        "resp_bytes, conn_state FROM weirvern.zeek_conn WHERE src_addr = %(a)s "
        "AND ts >= parseDateTime64BestEffort(%(ws)s) AND ts <= parseDateTime64BestEffort(%(we)s) ORDER BY ts LIMIT 200",
        params, "zeek_conn",
    )
    # TLS sessions WITH THEIR FINGERPRINTS -- the records a JA4-driven detection is ABOUT.
    # The models score `zeek_ja4_novelty` and the page used to show only flows, conn, DNS and
    # notices, so an alert that fired on a brand-new TLS stack had no pivot to the sessions
    # that carried it. `ja4_orig` rides along for the rare comparison against a pre-sort value.
    _q(
        "SELECT ts, dst_addr, dst_port, version, server_name, ja4, ja4_orig, "
        "validation_status FROM weirvern.zeek_ssl WHERE src_addr = %(a)s "
        "AND ts >= parseDateTime64BestEffort(%(ws)s) AND ts <= parseDateTime64BestEffort(%(we)s) ORDER BY ts LIMIT 100",
        params, "zeek_ssl",
    )
    # DNS is the highest-signal evidence for exfil and C2, so it is included here
    # rather than left in a table nothing reads.
    _q(
        "SELECT ts, query, qtype, rcode, answers, query_entropy "
        "FROM weirvern.zeek_dns WHERE src_addr = %(a)s "
        "AND ts >= parseDateTime64BestEffort(%(ws)s) AND ts <= parseDateTime64BestEffort(%(we)s) ORDER BY ts LIMIT 200",
        params, "zeek_dns",
    )
    _q(
        "SELECT ts, note, msg, actions FROM weirvern.zeek_notice "
        "WHERE src_addr = %(a)s "
        "AND ts >= parseDateTime64BestEffort(%(ws)s) AND ts <= parseDateTime64BestEffort(%(we)s) "
        "ORDER BY ts LIMIT 50",
        params, "notice",
    )
    # THE INPUTS BEHIND THE VERDICT. A model can only be as current as the sources feeding it;
    # an alert whose window is inside a gap must say that, not present a fresh-looking score.
    out["source_freshness"] = source_freshness(client)
    return out


def fingerprint_hosts(client, ja4: str, days: int = 7) -> dict:
    """Which hosts have presented this JA4 fingerprint, and when.

    THE HUNTING QUESTION THE IDENTITY CARD CANNOT ANSWER. The card shows ONE host's
    fingerprints; the question an analyst arrives with points the other way -- "who else uses
    this stack?" -- and it is the pivot from a fingerprint seen in one alert to every other host
    that presents it. Reads the RAW ssl records, not the identity verdicts, because a fleet
    still being identified must still be searchable, and a fingerprint seen twice on one host
    and once on another counts as two and one here.
    """
    token = (ja4 or "").strip()
    if not token:
        return {"ja4": "", "hosts": [], "count": 0, "reason": "no fingerprint given"}
    try:
        rows = client.query(
            """
            SELECT src_addr, count() AS sessions, min(ts) AS first_seen,
                   max(ts) AS last_seen, uniqExact(dst_addr) AS peers
            FROM weirvern.zeek_ssl
            WHERE ja4 = %(f)s AND ts >= now() - INTERVAL %(d)s DAY
            GROUP BY src_addr ORDER BY sessions DESC LIMIT 200
            """,
            parameters={"f": token, "d": int(days)},
        ).result_rows
    except Exception as exc:  # noqa: BLE001
        logger.warning("fingerprint lookup failed: %s", exc)
        return {"ja4": token, "hosts": [], "count": 0,
                "reason": f"could not read the ssl records: {type(exc).__name__}"}
    if not rows:
        # "COUNT 0" ALONE READS AS "NOTHING TO SEE" -- and a valid fingerprint whose hosts aged
        # out of the window is a different fact from one never seen (found 2026-10-16, in the
        # operator's "identity... it's not working"). The all-time probe turns the blank into a
        # sentence, and it is cheap: one indexed count.
        reason = f"no host presented this fingerprint in the last {int(days)} days"
        try:
            seen = client.query(
                "SELECT count(), max(ts) FROM weirvern.zeek_ssl WHERE ja4 = %(f)s",
                parameters={"f": token},
            ).result_rows
            total = int(seen[0][0]) if seen else 0
            if total:
                reason += (f"; it WAS seen {total} time(s) before that, most recently "
                           f"{seen[0][1]}")
        except Exception as exc:  # noqa: BLE001 -- the window answer already stands
            logger.debug("fingerprint all-time probe failed: %s", exc)
        return {"ja4": token, "hosts": [], "count": 0, "reason": reason}
    return {
        "ja4": token, "count": len(rows),
        "hosts": [
            {"src_addr": str(r[0]), "sessions": int(r[1] or 0),
             "first_seen": _iso(r[2]), "last_seen": _iso(r[3]), "peers": int(r[4] or 0)}
            for r in rows
        ],
    }


def _human_age(seconds: float) -> str:
    s = int(seconds)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m{s % 60}s"
    if s < 86400:
        return f"{s // 3600}h{(s % 3600) // 60}m"
    return f"{s // 86400}d{(s % 86400) // 3600}h"


human_age = _human_age


# ---------------------------------------------------------------------------
# sensor status: what the sensor is ACTUALLY doing
# ---------------------------------------------------------------------------

# How long a heartbeat is trusted. The sensor writes every HEARTBEAT_S; three intervals
# means a single missed write (a slow query, a brief stall) does not flap the display,
# while a dead process is reported within ~45s rather than never.
HEARTBEAT_S = 15
HEARTBEAT_STALE_S = HEARTBEAT_S * 3


def rank_sensor_row(row: dict, now: datetime.datetime | None = None) -> tuple:
    """The ONE rule for choosing which `sensor_status` row describes a sensor.

    Extracted so the fleet view and `sensor_status` cannot disagree about one dataset. A second
    ranking would be the same defect as a second staleness threshold: two readers of one table
    answering differently, with no way for an operator to tell which is lying.

    Rules, in order:
      1. A FRESH row beats a stale one. A stale row must never win.
      2. An INTERCEPTING row (`siphon`) beats a passive one. It describes the same physical
         sensor in a strictly more informative state, and it exists only while an intercept is
         genuinely running.
      3. Otherwise the newest wins.

    Returns a sort key, not the row, so callers take the rule without also taking this
    module's opinion about what the row means.
    """
    ts_value = row.get("ts")
    if isinstance(ts_value, datetime.datetime):
        # `_aware` on BOTH sides. ClickHouse returns aware datetimes while `now()` is naive, so
        # subtracting them raises -- the exact defect `_aware` exists to prevent, and which the
        # first version of this helper reintroduced by calling `now()` directly.
        age_s = (_aware(now or datetime.datetime.now(datetime.UTC)) - _aware(ts_value)).total_seconds()
    else:
        age_s = float("inf")
    fresh = age_s <= HEARTBEAT_STALE_S
    active = str(row.get("mode") or "") == MODE_SIPHON
    return (fresh, active, -age_s)


def best_sensor_row(rows: list[dict], now: datetime.datetime | None = None) -> dict | None:
    """The row that describes the sensor, by `rank_sensor_row`. None when there are no rows."""
    live = [r for r in rows if isinstance(r, dict)]
    if not live:
        return None
    return max(live, key=lambda r: rank_sensor_row(r, now))



def _aware(dt: datetime.datetime) -> datetime.datetime:
    """Make a datetime comparable to ClickHouse's, without inventing an offset.

    ClickHouse returns timezone-AWARE values (in the server's timezone), while
    `datetime.now()` returns a NAIVE one. Mixing them raises TypeError, so one side must be
    labelled -- and the label must be LOCAL, not UTC:

        datetime.now()          -> naive, meaning LOCAL time
        .replace(tzinfo=UTC)    -> WRONG: relabels local time as if it were UTC

    That mistake shifted every age by the container's offset. This deployment runs
    TZ=America/Chicago, so a heartbeat 29 seconds old computed as -17998s -- and because
    `stale` is `age > threshold`, a NEGATIVE age is never stale. A sensor dead for five
    minutes therefore reported `running: True`, which is precisely the failure this feature
    exists to prevent.

    `.astimezone()` on a naive value attaches the system's local timezone, which is what
    the naive value genuinely means. Aware values pass through untouched, and Python then
    compares across timezones correctly -- so this is correct regardless of TZ.
    """
    if dt.tzinfo is None:
        return dt.astimezone()
    return dt


def sensor_status(client, now: datetime.datetime | None = None) -> dict:
    """The sensor's own report of what it is doing, or an honest "unknown".

    WHY THIS EXISTS, AND WHY IT IS NOT JUST THE CONFIG VALUE: the GUI runs in its own pod
    and cannot see the sensor's filesystem, so the configured `SENSOR_MODE` was the only
    thing available to it -- and that is a statement of INTENT, not of reality. The two
    differ exactly when it matters: a siphon process that died, or was never started, still
    has SENSOR_MODE=siphon in the ConfigMap. Reporting the configured mode as though it were
    the running mode would show "intercepting 2 hosts" for a sensor that is not running.

    THE RULE THIS ENFORCES: a stale heartbeat is reported as NOT RUNNING, never as the
    last known state. That is the same class of bug as the always-empty Top Talkers and
    Zeek Services panels -- a display that looks healthy while being wrong.

    Returns a dict with `running`, `stale`, `age_s`, and the last reported details. Every
    field is present even when nothing was ever reported, so the caller never has to
    distinguish "key missing" from "null value".
    """
    now = _aware(now or datetime.datetime.now(datetime.UTC))
    out: dict = {
        "reported": False,
        "running": False,
        "stale": False,
        "age_s": None,
        "mode": "",
        "iface": "",
        "segment": "",
        "hosts": 0,
        "mappings": 0,
        "uptime_s": 0.0,
        "restores": 0,
        "refreshes": 0,
        "failures": [],
        # Other modes reporting from the same sensor, e.g. a passive capture alongside a live
        # intercept. Always a list, never absent, for the reason given below.
        "others": [],
        # True when a `siphon` row exists but has gone stale: an intercept ran and stopped, and
        # whether the node was restored cannot be determined from here. Present always, so a
        # consumer never has to distinguish a missing key from a false value.
        "intercept_stopped": False,
        "stale_after_s": HEARTBEAT_STALE_S,
        # Always present so a consumer never has to distinguish a missing key from a
        # null value -- the frontend checks `if (s.error)` and an absent key is a
        # different shape.
        "error": None,
    }
    # EVERY row, then choose deterministically in Python. `ORDER BY ts DESC LIMIT 1` was the
    # bug: the table is keyed (sensor_id, mode), so a sensor that is intercepting has TWO live
    # rows -- the worker publishes the configured mode (`loch`) and the intercept publishes its
    # own (`siphon`) -- and both beat on the same interval. Whichever wrote last won, so the GUI
    # alternated between them on every refresh. The data was never wrong; the reader was
    # picking by wall-clock instead of by meaning.
    #
    # The table is tiny (one row per sensor per mode), so reading all of it is cheaper than
    # being clever in SQL and much easier to reason about. The read is shared with
    # siphon_liveness via _sensor_rows so the two answers cannot disagree about one dataset.
    rows, err = _sensor_rows(client)
    if err is not None:
        # A missing table is the normal state before the schema Job runs, and it must not
        # be reported as "not running" -- those are different facts and conflating them
        # sends an operator looking for a dead sensor that was never started.
        out["error"] = err
        return out

    if not rows:
        out["error"] = (
            "no sensor has reported yet. The sensor writes a heartbeat every "
            f"{HEARTBEAT_S}s while it runs, so this means it has not started or cannot "
            "reach ClickHouse."
        )
        return out

    # WHICH ROW IS THE SENSOR. Two rules, in order:
    #
    #   1. An INTERCEPTING row (`siphon`) wins over a passive one. It describes the same physical
    #      sensor in a strictly more informative state -- it names the segment, the host count and
    #      a live watchdog -- and it exists only while an intercept process is actually running.
    #   2. Otherwise the FRESHEST row wins, but staleness is computed per row and a stale row is
    #      never chosen over a live one.
    #
    # This is deterministic: the same data always produces the same answer, which is what makes
    # the panel stop changing under a refresh.
    # Uses the SHARED rule (best_sensor_row / rank_sensor_row) rather than a local copy, so the
    # fleet view and this panel cannot pick different rows out of one dataset.
    best = best_sensor_row(rows, now)
    if best is None:
        # Unreachable: `rows` is non-empty by the guard above, and best_sensor_row returns None
        # only for an empty list. Stated rather than asserted away so the type narrows and so a
        # future edit to that guard cannot turn this into a None-dereference further down.
        out["error"] = "no sensor rows were readable"
        return out
    r = best

    # AN INTERCEPT THAT STOPPED IS NOT THE SAME AS NO INTERCEPT.
    #
    # Measured on the live box: an intercept publishes `siphon` while the worker publishes the
    # configured `loch`, both under one sensor_id. When the intercept process ENDS, its row goes
    # stale and `_rank` demotes it -- correctly, a stale row must never beat a live one -- so the
    # reader falls back to the live `loch` row and reports "passive capture, not in the path".
    #
    # That is a safe statement only if the restore actually happened. If the intercept was killed
    # before its watchdog could restore (`kill -9` is uncatchable), the forged ARP mappings are
    # STILL in the node's neighbours' caches: the box is in the path, and the panel says it is not.
    # An operator reading that would conclude their traffic is untouched when it is being relayed.
    #
    # So: report that an intercept RAN and stopped, and that the node may need checking. Not a
    # blocker and not a claim of danger -- a claim of uncertainty, which is the honest state, since
    # this reader cannot see the node's ARP caches from inside the GUI pod.
    stopped_intercept = False
    for row in rows:
        if str(row.get("mode") or "") != MODE_SIPHON:
            continue
        if row.get("sensor_id") != best.get("sensor_id"):
            continue
        row_ts = row.get("ts")
        if not isinstance(row_ts, datetime.datetime):
            continue
        if (now - _aware(row_ts)).total_seconds() > HEARTBEAT_STALE_S:
            stopped_intercept = True
    out["intercept_stopped"] = stopped_intercept

    # The OTHER row is reported, not discarded. A sensor running both a passive capture and an
    # intercept is a real and useful state, and hiding the second row is how "the panel is
    # silently showing half the truth" bugs start.
    others: list[dict] = []
    for row in rows:
        # Same SENSOR, different mode. Filtering on sensor_id matters: several worker replicas
        # report under their own pod names, and without it a different replica's heartbeat would
        # be listed as another mode of this sensor.
        if row.get("sensor_id") != best.get("sensor_id"):
            continue
        if row.get("mode") == best.get("mode"):
            continue
        row_ts = row.get("ts")
        if not isinstance(row_ts, datetime.datetime):
            continue
        row_age = (now - _aware(row_ts)).total_seconds()
        if row_age > HEARTBEAT_STALE_S:
            continue
        others.append({
            "mode": str(row.get("mode") or ""),
            "iface": str(row.get("iface") or ""),
            "hosts": int(row.get("hosts") or 0),
              "age_s": round(row_age, 1),
              # Per-mode, so a comparison of two modes on one sensor can show WHICH is
              # dropping packets -- the reason to show both rows at all.
              "capture_loss_pct": (None if row.get("capture_loss_pct") is None
                                   else float(row["capture_loss_pct"])),
        })
    out["others"] = others
    out.update({
        "reported": True,
        "mode": str(r.get("mode") or ""),
        "iface": str(r.get("iface") or ""),
        "segment": str(r.get("segment") or ""),
        "hosts": int(r.get("hosts") or 0),
        "mappings": int(r.get("mappings") or 0),
        "uptime_s": float(r.get("uptime_s") or 0.0),
        "restores": int(r.get("restores") or 0),
        "refreshes": int(r.get("refreshes") or 0),
          "failures": list(r.get("failures") or []),
          # None (not 0.0) when unmeasured. That distinction is the point of the column:
          # 0.0 is "measured, nothing lost", and a sensor with no capture_loss.log must
          # not be able to masquerade as one.
          "capture_loss_pct": (None if r.get("capture_loss_pct") is None
                               else float(r["capture_loss_pct"])),
          # None preserved, for the same reason as the percentage: an unmeasured count must not
          # read as a measured zero.
          "packets_recv": (None if r.get("packets_recv") is None else int(r["packets_recv"])),
          "packets_dropped": (None if r.get("packets_dropped") is None
                              else int(r["packets_dropped"])),
          # An empty string means this reporter did not measure host counters. The UI
          # renders a dash, never 0%, for that case.
          "host_stats": str(r.get("host_stats") or ""),
          # NULL is not-measured: an agent that never reported a channel did not measure "off".
          "channel_active": (None if r.get("channel_active") is None
                             else bool(r["channel_active"])),
          "channel_upstream": str(r.get("channel_upstream") or ""),
          "channel_downstream": str(r.get("channel_downstream") or ""),
          "channel_bridge": str(r.get("channel_bridge") or ""),
    })

    ts = r.get("ts")
    reported_running = bool(r.get("running"))
    if isinstance(ts, datetime.datetime):
        # Both sides normalised: see _aware for why this is not just a cast.
        age = (now - _aware(ts)).total_seconds()
        out["age_s"] = round(age, 1)
        out["stale"] = age > HEARTBEAT_STALE_S
        # A stale heartbeat overrides `running`: the process is gone regardless of what its
        # last write claimed, because nothing has written since.
        out["running"] = reported_running and not out["stale"]
        if out["stale"]:
            out["error"] = (
                f"the sensor last reported {_human_age(age)} ago "
                f"(heartbeats are every {HEARTBEAT_S}s), so it is no longer running. "
                f"The most recent mode it reported was '{out['mode']}'."
            )
    else:
        out["error"] = "the sensor heartbeat has an unreadable timestamp"
    return out


def _sensor_rows(client) -> tuple[list[dict], str | None]:
    """Every sensor_status row, or an error string. Never raises.

    Split out of sensor_status so siphon_liveness can apply its own rule over the same
    rows: sensor_status answers "which mode is this sensor in", while the liveness
    question is "does ANY row carry intercept evidence". Reading them with one query
    keeps the two answers from disagreeing about the same data.
    """
    try:
        rows = list(client.query(
            "SELECT sensor_id, mode, iface, segment, hosts, mappings, running, uptime_s, "
              "restores, refreshes, failures, ts, "
              "capture_loss_pct, packets_recv, packets_dropped, host_stats, interfaces, "
              "channel_active, channel_upstream, channel_downstream, channel_bridge "
            "FROM weirvern.sensor_status FINAL "
            "ORDER BY ts DESC"
        ).named_results())
        return rows, None
    except Exception as exc:  # noqa: BLE001
        logger.debug("sensor_status unavailable: %s", exc)
        return [], "sensor status is unavailable"


def siphon_liveness(configured_mode: str, client, now: datetime.datetime | None = None) -> dict:
    """Whether a siphon-CONFIGURED sensor has intercept evidence RIGHT NOW.

    SENSOR_MODE=siphon is a statement of INTENT -- a fact about a ConfigMap, which outlives
    every process that read it. An intercept is a RUNNING process that publishes its own
    heartbeat. The two agree exactly when nothing is wrong, and disagree in the worst way
    when something is.

    WHY THIS CHECK EXISTS (siphon-1): an in-cluster deployment with SENSOR_MODE=siphon could
    set the sysctls, print "mode siphon -- IN-PATH intercept" in the Zeek container, and
    redirect ZERO hosts, because the intercept was operator-triggered and nothing in the
    cluster ran it. Every surface that only reads the config reported a healthy in-path
    sensor. The defect class is the one the changelog keeps naming: a failure that renders
    identically to a successful measurement of zero.

    WHAT CHANGED IN 0.8.0: the WORKER now supervises the intercept when this mode is
    configured (admin/siphon_supervisor), so "configured but nothing running" is no longer
    the expected steady state -- it is a fault to investigate (an incomplete plan, an empty
    target list, missing privileges, or a crashing child). This check stays the loud one.

    WHAT COUNTS AS EVIDENCE, and why the naive answers are wrong:
      * mode=='siphon' alone is not enough -- the WORKER's own row also carries the
        configured mode, with zero mappings, so a config-read would pass while nothing
        intercepts.
      * `running` alone is not enough -- the worker's `running` means "Zeek logs are
        fresh", which is true on a healthy passive sensor too.
      * A fresh row is required -- a stale intercept row is a PAST intercept, reported
        separately as `stopped` (an intercept ran; whether it restored is unknowable
        from here).
      * So: intercept evidence is a FRESH row with mode 'siphon' AND mappings > 0.
        `mappings` is written only by an intercept (the worker always writes 0) and an
        intercept only starts after forging at least one mapping -- which is exactly the
        question being asked. A worker row with mode 'siphon', mappings 0, running 1 is
        NOT evidence and must not pass this check.

    Returns a dict; never raises. `error` is the loud explanation when a siphon-configured
    sensor has no live intercept, and None otherwise.
    """
    out: dict = {
        "applicable": str(configured_mode or "") == MODE_SIPHON,
        "configured_mode": str(configured_mode or ""),
        "live": False,
        "stopped": False,
        "verified": False,
        "hosts": 0,
        "mappings": 0,
        "age_s": None,
        "error": None,
    }
    if not out["applicable"]:
        # Passive mode has no intercept to expect. Returning before the query keeps this
        # check free for every loch deployment, which is most of them.
        return out

    rows, err = _sensor_rows(client)
    if err is not None:
        # "Cannot tell" is its own answer -- it must not be reported as "no intercept"
        # (a claim we cannot support) nor as live (a claim in the unsafe direction).
        out["error"] = (
            "SENSOR_MODE=siphon is configured but whether an intercept is running cannot "
            f"be determined: {err}."
        )
        return out
    if not rows:
        out["error"] = (
            "SENSOR_MODE=siphon is configured but no sensor has ever reported a heartbeat, "
            "so no intercept can be confirmed. The worker writes one every few seconds "
            "while it runs, so this means it has not started or cannot reach ClickHouse. "
            "Check: kubectl -n weirvern get pods"
        )
        return out

    now_aware = _aware(now or datetime.datetime.now(datetime.UTC))
    out["verified"] = True

    def _age_s(row: dict) -> float | None:
        ts_value = row.get("ts")
        if not isinstance(ts_value, datetime.datetime):
            return None
        return (now_aware - _aware(ts_value)).total_seconds()

    stopped = False
    fresh_evidence: dict | None = None
    for row in rows:
        if str(row.get("mode") or "") != MODE_SIPHON:
            continue
        age = _age_s(row)
        fresh = age is not None and age <= HEARTBEAT_STALE_S
        if fresh and int(row.get("mappings") or 0) > 0:
            fresh_evidence = row
            break
        if not fresh:
            # An intercept that RAN and went stale. Whether it restored its mappings is
            # unknowable from here; report the uncertainty rather than either answer.
            stopped = True

    out["stopped"] = stopped
    if fresh_evidence is not None:
        out["live"] = True
        out["hosts"] = int(fresh_evidence.get("hosts") or 0)
        out["mappings"] = int(fresh_evidence.get("mappings") or 0)
        out["age_s"] = round(_age_s(fresh_evidence) or 0.0, 1)
        return out

    # --- applicable, verified, and NOT live. This is the loud case. ---
    if stopped:
        out["error"] = (
            "SENSOR_MODE=siphon is configured and an intercept RAN on this sensor but is no "
            "longer running. Whether its forged ARP entries were restored cannot be "
            "determined from here: if the process was killed uncatchably (kill -9, or a "
            "SIGKILLed kubectl-exec client that outran the self-destruct deadline), hosts "
            "on the intercepted segment may still be routing through a sensor that is no "
            "longer relaying. Check the node's neighbour tables, or re-run an intercept "
            "to overwrite the mappings with the truth."
        )
    else:
        out["error"] = (
            "SENSOR_MODE=siphon is configured but NO intercept is running right now and "
            "the newest heartbeat reports zero mappings. Since 0.8.0 the WORKER supervises "
            "the intercept, so this is a fault, not the expected state -- the supervisor "
            "refused to run it (an incomplete plan, an empty target list, or missing "
            "privileges; its reason is on the sensor panel and in the worker log), or it "
            "is still waiting for the sensor's capabilities. Check: kubectl -n weirvern "
            "logs deploy/weirvern-worker | grep siphon. If you intended interception, "
            "also make sure INTERCEPT_TARGETS names hosts; if this sensor should be "
            "passive, set SENSOR_MODE=loch (it also drops the extra privileges siphon "
            "mode requires). The intercept can still be run by hand, operator-triggered "
            "with `weirvern intercept --iface ... --segment ...`, which is what the "
            "supervisor runs for you."
        )
    return out


def _opt_count(value) -> int | None:
    """A packet count, or None when it was not measured.

    `max(0, int(value or 0))` looked defensive and was wrong: it converts an UNMEASURED count into
    a measured zero, so a sensor whose log carries no counter field reports "0 packets received"
    while it is receiving millions. The column is Nullable so this can stay honest.
    """
    if value is None:
        return None
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# alert review state (soc-1)
# ---------------------------------------------------------------------------

# The dispositions an analyst can set. Empty string is a REAL state, not absence: it means
# "cleared" -- the row goes back to unreviewed. Kept in one tuple so the API, the schema
# comment, and the tests cannot drift.
VALID_REVIEW_STATES = ("ack", "resolved", "false_positive", "")

# The wire value for "the reviews table could not be read". Distinct from both the empty
# string ("not reviewed") and any real state, because reporting a read failure as
# "unreviewed" would tell the analyst nothing has been reviewed when the truth is that we
# cannot see whether anything has.
REVIEW_UNAVAILABLE = "unavailable"


def _audit_humanize(sec: float) -> str:
    """Seconds to the shortest honest span ("45s", "3h", "9d"). Display only."""
    sec = max(0.0, float(sec))
    if sec < 90:
        return f"{int(sec)}s"
    if sec < 5400:
        return f"{int(sec / 60)}m"
    if sec < 129600:
        return f"{int(sec / 3600)}h"
    return f"{int(sec / 86400)}d"


# WL-2: THE PER-SENSOR PROBLEMS AS ISSUE FINDINGS.
#
# These used to be prose in the weirling drill-down: "capture loss is 62.5%", "registered for
# segment 'fifth floor' but reporting 'sixth floor'". The operator's 2026-10-18 direction makes
# the sheet change-only, so the problems move to the surface that already owns issues (Logs) --
# extracted here as a PURE function over one fleet row, so the classes are unit-testable without
# a database and the audit cannot quietly stop emitting them.
CAPTURE_LOSS_WARN_PCT = 5.0


def sensor_issues(row: dict) -> list[dict]:
    """Findings for one sensor row: measured capture loss, and a contradicted segment."""
    out: list[dict] = []
    sid = str(row.get("sensor_id") or "")
    fix = {"view": "weirlings", "sensor": sid, "label": "open the sensor"}
    loss = row.get("capture_loss_pct")
    if loss is not None:
        try:
            pct = float(loss)
        except (TypeError, ValueError):
            pct = None
        # MEASURED ONLY. An unmeasured loss (NULL) is not an issue and must never be reported
        # as 0%: "not measured" and "measured, nothing lost" are different facts.
        if pct is not None and pct >= CAPTURE_LOSS_WARN_PCT:
            out.append({
                "class": "capture_loss", "severity": "warn", "subject": sid,
                "detail": (f"dropping {pct:g}% of packets "
                           f"({int(row.get('packets_recv') or 0)} received, "
                           f"{int(row.get('packets_dropped') or 0)} dropped): this sensor is "
                           f"blind to most of what is on the wire"),
                "fix": fix,
            })
    declared = str(row.get("segment") or "").strip()
    reported = str(row.get("reported_segment") or "").strip()
    if declared and reported and declared != reported:
        out.append({
            "class": "segment_mismatch", "severity": "info", "subject": sid,
            "detail": f"registered for segment '{declared}' but reporting '{reported}'",
            "fix": fix,
        })
    return out


def pipeline_audit(client, *, now=None) -> dict:
    """The pipeline auditing itself (BF-13; Datadog's monitor-quality, Splunk's content
    management, Hurricane Labs' hygiene lists). Four classes, each read INDEPENDENTLY: a
    class that cannot be read is an entry in `errors`, never a silently absent finding --
    "nothing found" and "the check did not run" must never look alike here, because this
    page's whole job is telling the operator which of the two they are looking at. Every
    finding carries the fix, and the fix names the surface that owns it.
    """
    import datetime as _dt  # noqa: PLC0415

    from weirvern import fleet_store  # noqa: PLC0415

    now = now or _dt.datetime.now(_dt.UTC)
    findings: list[dict] = []
    errors: dict[str, str] = {}

    # ── silent sensors: declared and enabled, but the hub cannot hear them
    try:
        f = fleet_store.build_fleet(client, now=now)
        if not f.get("available"):
            errors["silent_sensors"] = str(f.get("reason") or "the registry did not answer")
        else:
            if f.get("heartbeats_available") is False:
                errors["heartbeats"] = str(f.get("heartbeat_reason") or "heartbeats unreadable")
            for r in f.get("sensors") or []:
                if (r.get("registered") and r.get("enabled")
                        and r.get("state") in ("stale", "never_seen")):
                    age = r.get("age_s")
                    in_path = str(r.get("expected_mode") or "").lower() == "siphon"
                    detail = ("declared and enabled but never heard from"
                              + (" — in-path, so its segment may be waiting for it"
                                 if in_path else "")
                              if r.get("state") == "never_seen" or age is None
                              else f"silent for {_audit_humanize(age)}"
                                   f" (stale after {r.get('stale_after_s', '?')}s)")
                    findings.append({
                        "class": "silent_sensor", "severity": "warn",
                        "subject": str(r.get("sensor_id") or ""),
                        "detail": detail, "elapsed_s": int(age) if age is not None else None,
                        "fix": {"view": "weirlings", "sensor": str(r.get("sensor_id") or ""),
                                "label": "open the sensor"},
                    })
                # WL-2: the per-sensor problems (loss, segment) ride the same fleet pass.
                findings.extend(sensor_issues(r))
    except Exception as exc:  # noqa: BLE001
        logger.warning("audit: silent sensors failed: %s", exc)
        errors["silent_sensors"] = type(exc).__name__

    # ── expired rules: a block whose expiry has elapsed -- enforcement already stopped, the
    #    row is waiting to be cleaned up or extended. The elapsed column is the "muted how
    #    long" fact (BF-13 acceptance), so an operator can tell a stale housekeeping item
    #    from a fresh one.
    try:
        rows = client.query(
            "SELECT rule_id, domain, dst_cidr, expires_at FROM weirvern.sluice_rules FINAL "
            "WHERE revoked_at IS NULL AND disabled_at IS NULL "
            "AND expires_at IS NOT NULL AND expires_at <= %(now)s "
            "ORDER BY expires_at LIMIT 200",
            parameters={"now": now.replace(tzinfo=None)},
        ).result_rows
        for rid, domain, dst, exp in rows:
            elapsed = None
            if exp is not None:
                base = now.replace(tzinfo=None)
                # CLICKHOUSE CAN RETURN AN AWARE DATETIME. Subtracting it from the naive UTC
                # base raised TypeError, which the Issues list reported as "expired_rules could
                # not run" and silently omitted every expired rule. Normalize the stored value.
                exp_naive = exp.replace(tzinfo=None) if exp.tzinfo is not None else exp
                elapsed = max(0.0, (base - exp_naive).total_seconds())
            findings.append({
                "class": "expired_rule", "severity": "info", "subject": str(rid),
                "detail": ("domain rule for " + str(domain)) if domain
                          else ("block of " + str(dst)),
                "elapsed_s": int(elapsed) if elapsed is not None else None,
                # US-3: the fix carries the rule id, so the landing is the RULE (its row on
                # Sluice), not the top of a page the operator then has to search.
                "fix": {"view": "sluice", "rule_id": str(rid),
                        "label": "adjust or revoke on Sluice"},
            })
    except Exception as exc:  # noqa: BLE001
        logger.warning("audit: expired rules failed: %s", exc)
        errors["expired_rules"] = type(exc).__name__

    # ── stuck rules: firing without a quiet week. A rule that has hit SOMETHING every few
    #    minutes for a week is either doing exactly its job or hiding a problem nobody read;
    #    either way a person should say so on purpose (the alert-budget rule, one layer up).
    try:
        old = (now - _dt.timedelta(days=7)).replace(tzinfo=None)
        recent = (now - _dt.timedelta(hours=1)).replace(tzinfo=None)
        rows = client.query(
            "SELECT rule_id, count(), min(ts), max(ts) FROM weirvern.sluice_events "
            "WHERE ts >= %(since)s AND ts <= %(until)s GROUP BY rule_id "
            "HAVING min(ts) <= %(old)s AND max(ts) >= %(recent)s LIMIT 100",
            parameters={"since": (now - _dt.timedelta(days=30)).replace(tzinfo=None),
                        "until": now.replace(tzinfo=None),
                        "old": old, "recent": recent},
        ).result_rows
        for rid, n, first, _last in rows:
            span = ""
            if first is not None:
                span = f" since {_audit_humanize((now.replace(tzinfo=None) - first).total_seconds())}"
            findings.append({
                "class": "stuck_rule", "severity": "warn", "subject": str(rid),
                "detail": f"firing without a quiet week{span} ({int(n or 0)} hits in 30d) "
                          f"— still wanted?",
                "elapsed_s": int((now.replace(tzinfo=None) - first).total_seconds())
                             if first is not None else None,
                "fix": {"view": "blocked", "rule_id": str(rid),
                        "label": "read the hits on Blocked"},
            })
    except Exception as exc:  # noqa: BLE001
        logger.warning("audit: stuck rules failed: %s", exc)
        errors["stuck_rules"] = type(exc).__name__

    # ── unowned detectors: the BF-12 registry, audited. An unregistered or ownerless
    #    detector cannot page -- which is correct -- but somebody should decide whether that
    #    is deliberate, so it is listed until it is.
    try:
        ov = detectors_overview(client)
        if not ov.get("available"):
            errors["detectors"] = str(ov.get("reason") or "the registry did not answer")
        else:
            for d in ov["detectors"]:
                if not d["known"]:
                    findings.append({
                        "class": "unowned_detector", "severity": "warn", "subject": d["name"],
                        "detail": "unregistered — no owner, no runbook: it cannot page",
                        "elapsed_s": None,
                        "fix": {"view": "anomalies", "detector": d["name"],
                                "label": "show its alerts"},
                    })
                elif not d["loud"] or not d["owner"]:
                    findings.append({
                        "class": "unowned_detector", "severity": "warn", "subject": d["name"],
                        "detail": "console-only: no owner or loud permission yet",
                        "elapsed_s": None,
                        "fix": {"view": "anomalies", "detector": d["name"],
                                "label": "show its alerts"},
                    })
    except Exception as exc:  # noqa: BLE001
        logger.warning("audit: detectors failed: %s", exc)
        errors["detectors"] = type(exc).__name__

    counts: dict[str, int] = {}
    for fnd in findings:
        counts[fnd["class"]] = counts.get(fnd["class"], 0) + 1
    return {"available": True, "reason": "", "now": now.isoformat(),
            "findings": findings, "counts": counts, "errors": errors}


def calibration_overview(client, settings=None) -> dict:
    """The latest shadow calibration per model, with its budget and age.

    A failed read is a state: `available:false` and the reason, like every other panel. A model
    with no row is listed as `missing`, never silently omitted -- "not calibrated yet" is a fact
    the operator needs before trusting a threshold. `eligibility` spells out the same decision
    the ensemble gate reads, rather than making the operator infer it from two percentages.
    """
    try:
        res = client.query(
            "SELECT model_name, scope, subject, statistic, target_far, threshold, "
            "p50, p95, p99, sample_count, validation_count, observed_far, "
            "reference_source, model_version, computed_at, coverage, excluded_windows, "
            "coverage_detail, coverage_observed, coverage_expected, missing_mode "
            "FROM weirvern.ml_calibration FINAL "
            "ORDER BY model_name, scope, subject"
        )
    except Exception as exc:  # noqa: BLE001
        # THE COVERAGE COLUMNS ARRIVED IN 056 AND THE COUNTS IN 058. A deployment on an older
        # schema must still render the calibration table; the missing fields read as unrecorded
        # rather than taking the whole panel down.
        logger.warning("calibration coverage columns unavailable (%s); reading the pre-056 "
                       "columns", exc)
        try:
            res = client.query(
                "SELECT model_name, scope, subject, statistic, target_far, threshold, "
                "p50, p95, p99, sample_count, validation_count, observed_far, "
                "reference_source, model_version, computed_at "
                "dateDiff('second', computed_at, now()) AS age_s "
                "FROM weirvern.ml_calibration FINAL "
                "ORDER BY model_name, scope, subject"
            )
        except Exception as exc2:  # noqa: BLE001
            logger.warning("calibration_overview failed: %s", exc2)
            return {"available": False,
                    "reason": f"calibration query failed: {type(exc2).__name__}",
                    "rows": []}
    cols = list(res.column_names)
    rows = []
    for r in res.result_rows:
        row = dict(zip(cols, r, strict=False))
        for column, default in (("coverage", None), ("excluded_windows", 0),
                                ("coverage_detail", ""), ("coverage_observed", None),
                                ("coverage_expected", None), ("missing_mode", "")):
            row.setdefault(column, default)
        computed = row["computed_at"]
        row["computed_at"] = (computed.isoformat() if hasattr(computed, "isoformat")
                              else str(computed or ""))
        rows.append(row)
    try:
        from weirvern.config import FUSED_MODEL as _FUSED  # noqa: PLC0415
        from weirvern.models.eligibility import evidence_from_row  # noqa: PLC0415

        multiple = float(getattr(settings, "ml_eligibility_multiple", 3.0) or 3.0)
        target = float(getattr(settings, "ml_target_far", 0.01) or 0.01)
        retrain_h = float(getattr(settings, "retrain_every_h", 6) or 6)
        grace_h = float(getattr(settings, "ml_calibration_grace_h", 1.0) or 0.0)
        floor = float(getattr(settings, "ml_min_feature_coverage", 0.15) or 0.15)
        for row in rows:
            age_s = row.pop("age_s", None)
            if str(row.get("model_name")) == _FUSED:
                # The fused score is the decision's own number; it is not a detector and cannot be
                # judged against a detector's tolerance.
                row["eligible"] = None
                row["eligibility"] = "the fused score itself"
                continue
            evidence = evidence_from_row(
                str(row.get("model_name") or ""), {**row, "age_hours":
                                                   (float(age_s) / 3600.0)
                                                   if age_s is not None else None},
                target_far=target, multiple=multiple, retrain_every_h=retrain_h,
                grace_h=grace_h, min_coverage=floor)
            row["eligible"] = evidence.calibrated
            row["eligibility"] = ("eligible" if evidence.calibrated
                                  else f"not contributing: {evidence.reason}")
    except Exception as exc:  # noqa: BLE001
        logger.warning("calibration eligibility words unavailable: %s", exc)
        for row in rows:
            row["eligible"] = None
            row["eligibility"] = "unknown"
    return {"available": True, "reason": "", "rows": rows}


def shadow_overview(client) -> dict:
    """Counts and freshness for the shadow ML channels, each read independently.

    These are not production detectors: none of them writes an alert. The card exists so the
    Models tab can show that the new layer is actually collecting, and can name an unreadable
    channel instead of rendering it as an empty success.
    """
    channels = (
        ("hdbscan", "HDBSCAN challenger", "weirvern.ml_candidate_scores",
         "uniqExact(extract(evidence, 'cluster=([0-9]+)'))", "clusters",
         "model_name = 'HDBSCAN'"),
        ("external", "External exposure", "weirvern.ml_candidate_scores",
         "uniqExact(src_addr)", "hosts", "model_name = 'External exposure'"),
        ("temporal", "Matrix Profile", "weirvern.ml_temporal_scores",
         "uniqExact(metric)", "metrics", ""),
        ("changepoints", "Change points", "weirvern.ml_changepoints",
         "uniqExact(src_addr)", "hosts", ""),
        ("drift", "Drift", "weirvern.ml_drift",
         "uniqExact(model_name)", "models", ""),
    )
    rows = []
    for key, label, table, detail_expr, detail_label, where in channels:
        try:
            sql = ("SELECT count() AS n, max(computed_at) AS latest, "
                   + detail_expr + " AS detail FROM " + table)
            if where:
                sql += " WHERE " + where
            res = client.query(sql)
            n, latest, detail = res.result_rows[0] if res.result_rows else (0, None, 0)
            latest_text = ""
            if latest is not None:
                latest_text = (latest.isoformat() if hasattr(latest, "isoformat")
                               else str(latest))
            rows.append({
                "key": key, "label": label, "available": True, "reason": "",
                "rows": int(n or 0), "detail": int(detail or 0),
                "detail_label": detail_label,
                "latest": latest_text,
                "state": "collecting" if int(n or 0) else "empty",
            })
        except Exception as exc:  # noqa: BLE001
            rows.append({
                "key": key, "label": label, "available": False,
                "reason": f"{type(exc).__name__}: {str(exc)[:120]}",
                "rows": 0, "detail": 0, "detail_label": detail_label,
                "latest": "", "state": "unavailable",
            })
    # Calibration is a first-class shadow channel even though its rows live in its own table.
    try:
        res = client.query(
            "SELECT count() AS n, max(computed_at) AS latest FROM weirvern.ml_calibration FINAL"
        )
        n, latest = res.result_rows[0] if res.result_rows else (0, None)
        latest_text = ""
        if latest is not None:
            latest_text = (latest.isoformat() if hasattr(latest, "isoformat")
                           else str(latest))
        rows.append({
            "key": "calibration", "label": "Calibration", "available": True, "reason": "",
            "rows": int(n or 0), "detail": int(n or 0), "detail_label": "models",
            "latest": latest_text,
            "state": "collecting" if int(n or 0) else "empty",
        })
    except Exception as exc:  # noqa: BLE001
        rows.append({
            "key": "calibration", "label": "Calibration", "available": False,
            "reason": f"{type(exc).__name__}: {str(exc)[:120]}",
            "rows": 0, "detail": 0, "detail_label": "models",
            "latest": "", "state": "unavailable",
        })
    return {"available": True, "reason": "", "rows": rows}


# The fusion pass runs with the hourly shadow specialists; two missed passes is the point at
# which the panel should say the answer is old rather than present it as current.
RIPPLE_STALE_AFTER_S = 2 * 3600
_RIPPLE_STATUS_RANK = {"ripple": 0, "observation": 1, "unknown": 2}


def ripple_overview(client, *, limit: int = 50) -> dict:
    """The latest fused ripple evaluation, read from `ml_ripple` (RIP-5).

    THREE STATES, NOT ONE: an unreadable table, a table with no evaluation yet, and an
    evaluation that fused nothing are different facts, and the Models card must name which one
    it is looking at. Collapsing them into an empty list is how "not running" and "running and
    finding nothing" become the same picture.

    `pageable` is false by construction: the page decision belongs to the alert budget, and a
    shadow pass that could page would be a second, unaudited alert path.
    """
    empty = {"available": False, "reason": "", "pageable": False, "rows": [], "counts": {},
             "contributors": [], "scales": [], "families": [], "unknown": []}
    try:
        head = client.query(
            "SELECT count() AS n, max(evaluated_at) AS ts FROM weirvern.ml_ripple"
        ).result_rows
    except Exception as exc:  # noqa: BLE001 - a panel must not break the page
        return {**empty, "reason": f"cannot read the ripple table: {type(exc).__name__}: "
                                   f"{str(exc)[:160]}"}
    total, latest = head[0] if head else (0, None)
    if not int(total or 0) or latest is None:
        return {**empty, "reason": "no ripple evaluation has been recorded yet"}

    try:
        raw = client.query(
            "SELECT evaluated_at, src_addr, status, reason, confidence, combined_p, families, "
            "scales, contributors, unknown_channels, channel_count, model_version "
            "FROM weirvern.ml_ripple WHERE evaluated_at = %(ts)s",
            parameters={"ts": latest},
        ).result_rows
    except Exception as exc:  # noqa: BLE001
        return {**empty, "reason": f"cannot read the ripple evaluation: {type(exc).__name__}: "
                                   f"{str(exc)[:160]}"}

    def _list(value) -> list:
        if isinstance(value, list):
            return value
        try:
            parsed = json.loads(value or "[]")
        except (TypeError, ValueError):
            return []
        return parsed if isinstance(parsed, list) else []

    rows: list[dict[str, Any]] = []
    for (_evaluated_at, src, status, reason, confidence, combined_p, families, scales,
         contributors, unknown, channel_count, version) in raw:
        rows.append({
            "src_addr": str(src or ""),
            "status": str(status or "unknown"),
            "reason": str(reason or ""),
            "confidence": float(confidence or 0.0),
            "combined_p": float(combined_p or 0.0),
            "families": _list(families),
            "scales": _list(scales),
            "contributors": _list(contributors),
            "unknown": _list(unknown),
            "channel_count": int(channel_count or 0),
            "model_version": str(version or ""),
        })
    if not rows:
        return {**empty, "reason": "the recorded evaluation has no rows for its own timestamp"}

    rows.sort(key=lambda r: (_RIPPLE_STATUS_RANK.get(r["status"], 9), -r["confidence"]))
    headline = rows[0]
    stamp = latest.replace(tzinfo=datetime.UTC) if latest.tzinfo is None else latest
    age = max(0.0, (utcnow() - stamp).total_seconds())
    counts = Counter(r["status"] for r in rows)
    return {
        "available": True,
        "reason": "",
        "pageable": False,
        "evaluated_at": stamp.isoformat(),
        "age_s": round(age, 1),
        "stale": age > RIPPLE_STALE_AFTER_S,
        "status": headline["status"],
        "headline_reason": headline["reason"],
        "src_addr": headline["src_addr"],
        "confidence": headline["confidence"],
        "combined_p": headline["combined_p"],
        "families": headline["families"],
        "scales": headline["scales"],
        "contributors": headline["contributors"],
        "unknown": headline["unknown"],
        "model_version": headline["model_version"],
        "counts": {"hosts": len(rows), "ripple": counts.get("ripple", 0),
                   "observation": counts.get("observation", 0),
                   "unknown": counts.get("unknown", 0)},
        "rows": rows[:limit],
    }


def detectors_overview(client) -> dict:
    """The registry joined to what it actually caught: fired and acted-on per detector.

    Rows are the registry UNION the detectors seen in the data -- an unregistered detector
    shows up as exactly that, which is the signal to register it (or leave it quiet on
    purpose). Counts failure is a state with its reason, never an empty registry.
    """
    from weirvern import detector_registry as dr  # noqa: PLC0415

    seen: dict[str, int] = {}
    acted: dict[str, int] = {}
    try:
        for name_str, n in client.query(
            "SELECT detected_by_models, count() FROM weirvern.netflow_anomalies "
            "GROUP BY detected_by_models"
        ).result_rows:
            for nm in dr.involved(str(name_str or "")):
                seen[nm] = seen.get(nm, 0) + int(n or 0)
        for name_str, n in client.query(
            "SELECT a.detected_by_models, count() FROM weirvern.netflow_anomalies AS a "
            "INNER JOIN (SELECT window_start, src_addr FROM weirvern.alert_reviews FINAL "
            "WHERE state != '') AS r "
            "ON a.window_start = r.window_start AND a.src_addr = r.src_addr "
            "GROUP BY a.detected_by_models"
        ).result_rows:
            for nm in dr.involved(str(name_str or "")):
                acted[nm] = acted.get(nm, 0) + int(n or 0)
    except Exception as exc:  # noqa: BLE001
        logger.warning("detector counts failed: %s", exc)
        return {"available": False, "reason": f"detector counts failed: {type(exc).__name__}",
                "detectors": []}
    out = []
    for nm in sorted(set(dr.DETECTORS) | set(seen)):
        st = dr.detector_status(nm)
        out.append({"name": nm, "owner": st["owner"], "runbook": st["runbook"],
                    "rule": st["rule"], "loud": st["loud"], "known": st["known"],
                    "fired": seen.get(nm, 0), "acted": acted.get(nm, 0)})
    return {"available": True, "reason": "", "detectors": out}


def anomaly_discipline_counts(client, *, min_score: float = 0.0, host: str = "",
                              hours: float = 24) -> dict:
    """Fired vs acted-on, the alert-budget line (BF-12; SRE workbook [S58]).

    `fired` counts the anomaly rows under the same min-score/host filters the severity tiles
    use. `acted` counts disposed occurrences from the review history -- the reviews table
    carries no score, so the score floor cannot apply to it; host can, and does. A failed
    read is a state with its reason, never zeros that would read as a calm queue.
    """
    where = ["anomaly_score >= %(s)s",
             "window_start >= %(since)s AND window_start <= %(until)s"]
    params: dict = {"s": float(min_score), **timewindow.w(hours)}
    if host:
        where.append("src_addr = %(host)s")
        params["host"] = str(host)
    try:
        fired = int(client.query(
            "SELECT count() FROM weirvern.netflow_anomalies WHERE " + " AND ".join(where),
            parameters=params,
        ).result_rows[0][0] or 0)
        rwhere = ["state != ''"]
        rparams: dict = {}
        if host:
            rwhere.append("src_addr = %(host)s")
            rparams["host"] = str(host)
        rows = client.query(
            "SELECT state, count() FROM weirvern.alert_reviews FINAL WHERE "
            + " AND ".join(rwhere) + " GROUP BY state",
            parameters=rparams,
        ).result_rows
        by_state = {str(r[0]): int(r[1] or 0) for r in rows}
    except Exception as exc:  # noqa: BLE001
        logger.warning("discipline counts failed: %s", exc)
        return {"available": False, "reason": f"discipline counts failed: {type(exc).__name__}"}
    return {"available": True, "reason": "", "fired": fired,
            "acted": sum(by_state.values()), "by_state": by_state}


def write_review(client, *, window_start: str, src_addr: str, state: str,
                 note: str = "") -> bool:
    """Record an analyst's disposition of one anomaly. Returns whether it landed.

    The review is keyed (window_start, src_addr) -- the same key as the anomaly it reviews
    -- so no id is minted or passed around. ReplacingMergeTree(reviewed_at): a later write
    replaces the earlier one, which is what "current disposition" means.

    Raises ValueError for a state outside VALID_REVIEW_STATES. That is a programming/API
    error (the route validates first), not a runtime failure, and both layers refusing it
    is deliberate: the route gives the caller a 400 with a reason, and this guard means a
    future caller that skips the route still cannot write a state the UI cannot render.
    """
    if state not in VALID_REVIEW_STATES:
        raise ValueError(
            f"unknown review state {state!r}; expected one of {VALID_REVIEW_STATES}"
        )
    stamp = _parse_stamp(window_start)
    if stamp is None:
        raise ValueError(f"unreadable window_start {window_start!r}")
    client.insert(
        "weirvern.alert_reviews",
        [[stamp, src_addr, state, note, datetime.datetime.now(datetime.UTC)]],
        column_names=["window_start", "src_addr", "state", "note", "reviewed_at"],
    )
    return True


def _parse_stamp(value) -> datetime.datetime | None:
    """A window_start from either a datetime (ClickHouse result) or an ISO string (JSON body).

    The browser round-trips the exact value the server sent it, so both forms must parse.
    Naive and aware inputs are both kept as wall-clock: ClickHouse's DateTime64 carries no
    zone, and re-deriving one here would shift the key and orphan the review from its row.
    """
    if isinstance(value, datetime.datetime):
        return value.replace(tzinfo=None) if value.tzinfo else value
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed.replace(tzinfo=None) if parsed.tzinfo else parsed


def write_watch(client, *, src_addr: str, watching: bool) -> bool:
    """Record the operator's watch state for one host (the alert action cell's Watch toggle).

    A WRITE like write_review: validated here even though the route validates too, so a
    future caller that skips the route still cannot store what the fleet cannot render.
    """
    addr = (src_addr or "").strip()
    if not addr or len(addr) > 64:
        raise ValueError(f"implausible src_addr {src_addr!r}")
    try:
        ipaddress.ip_address(addr)
    except ValueError as exc:
        raise ValueError(f"unreadable src_addr {addr!r}") from exc
    client.insert(
        "weirvern.host_watches",
        [[addr, 1 if watching else 0, datetime.datetime.now(datetime.UTC)]],
        column_names=["src_addr", "watching", "watched_at"],
    )
    return True


def watch_index(client) -> tuple[set[str], str | None]:
    """The set of watched hosts, for merging into anomaly rows and the watched filter.

    Returns (addresses, error). The error string is the honest "cannot tell": a missing
    host_watches table (schema job not re-run on this deployment) must not read as
    "nothing is watched" -- that would silently empty the list the operator built.
    """
    try:
        res = client.query(
            "SELECT src_addr FROM weirvern.host_watches FINAL WHERE watching = 1"
        )
        return {row[0] for row in res.result_rows}, None
    except Exception as exc:  # noqa: BLE001
        return set(), str(exc)


def review_index(client, hours: int = 72) -> tuple[dict[tuple, dict], str | None, datetime.datetime | None]:
    """Reviews keyed by (window_start, src_addr), for merging into anomaly rows.

    Returns (index, error, covered_since). The error string is the honest "cannot tell": a missing
    alert_reviews table (schema job has not run yet on an older deployment) must not read as
    "nothing has been reviewed", so the caller distinguishes the two and the UI renders a distinct
    chip for each.

    `covered_since` is the index's OWN lower bound, returned rather than recomputed by the caller.
    Measured defect: the anomalies query has no time bound while this one reads a 72h window, so an
    older row found no match and was labelled "unreviewed" -- a false claim about the operator's
    work. The caller cannot fix that by guessing the window; the window has to come from here, or
    the two drift apart the next time either changes.
    """
    covered_since = datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=hours)
    try:
        res = client.query(
            "SELECT window_start, src_addr, state, note, reviewed_at "
            "FROM weirvern.alert_reviews FINAL "
            "WHERE window_start >= %(since)s AND window_start <= %(until)s",
            parameters={**timewindow.w(hours)},
        )
        idx: dict[tuple, dict] = {}
        for row in res.result_rows:
            # NORMALISED THROUGH _parse_stamp, the same function attach_reviews uses for
            # the lookup. Measured on the live box: ClickHouse returns window_start as a
            # TZ-AWARE datetime (the server's timezone), and building the index with the
            # raw value while looking it up with a naive one made key equality FAIL for
            # every row -- the review was stored and read back correctly, and then silently
            # not merged, so a false-positive marking looked like it never saved.
            key = (_parse_stamp(row[0]), row[1])
            idx[key] = {"state": row[2], "note": row[3], "reviewed_at": row[4]}
        return idx, None, covered_since
    except Exception as exc:  # noqa: BLE001
        logger.debug("alert_reviews unavailable: %s", exc)
        return {}, "review state is unavailable (has the schema job run since this feature deployed?)", covered_since


def adjustment_index(client, hours: int = 72) -> tuple[dict[tuple, dict], str | None]:
    """Review adjustments keyed by (window_start, src_addr), for the review cell's provenance.

    A missing adjustment table is an explicit error, not an empty provenance claim -- the same
    rule the review index follows. The table is additive; an older deployment may not have it.
    """
    from weirvern.models.active_learning import is_effective  # noqa: PLC0415

    try:
        since = datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=max(1, int(hours)))
        rows = client.query(
            "SELECT adjustment_id, created_at, reviewer, scope, subject, metric, "
            "before_value, after_value, reason, review_window_start, review_src_addr, "
            "expiry, reverted_at, revert_reason, active "
            "FROM weirvern.ml_review_adjustments FINAL "
            "WHERE created_at >= %(since)s AND created_at <= %(until)s ORDER BY created_at",
            parameters={"since": since, "until": datetime.datetime.now(datetime.UTC)},
        ).result_rows
        idx: dict[tuple, dict] = {}
        for row in rows:
            key = (_parse_stamp(row[9]), str(row[10]))
            idx[key] = {
                "adjustment_id": row[0], "reviewer": row[2], "scope": row[3],
                "subject": row[4], "metric": row[5], "before_value": row[6],
                "after_value": row[7], "reason": row[8], "expiry": row[11],
                "reverted_at": row[12], "revert_reason": row[13], "active": row[14],
                "effective": is_effective({"active": row[14], "expiry": row[11],
                                           "reverted_at": row[12]}),
            }
        return idx, None
    except Exception as exc:  # noqa: BLE001
        logger.debug("ml_review_adjustments unavailable: %s", exc)
        return {}, "adjustment provenance unavailable (has the schema job run since this feature deployed?)"


def attach_adjustments(rows: list[dict], idx: dict[tuple, dict],
                       error: str | None) -> list[dict]:
    """Attach the newest adjustment to each grouped anomaly row, if one exists."""
    for row in rows:
        row["review_adjustment"] = None
        if error:
            row["adjustment_error"] = error
            continue
        windows = row.get("windows") or []
        stamps = [entry.get("window") for entry in windows if entry.get("window")]
        if not stamps:
            continue
        when = _parse_stamp(stamps[-1])
        entry = idx.get((when, row.get("src_addr"))) if when else None
        if entry:
            row["review_adjustment"] = entry
    return rows


def attach_reviews(rows: list[dict], idx: dict[tuple, dict], error: str | None,
                   covered_since=None) -> list[dict]:
    """Merge review state onto anomaly dicts, in place. Returns the rows.

    Every row gains `review_state` and `review_note` so a consumer never has to
    distinguish a missing key from a null value -- the rule the sensor payload already
    follows. On a read failure every row is marked REVIEW_UNAVAILABLE rather than left
    looking unreviewed.

    ── A ROW OLDER THAN THE REVIEW WINDOW IS NOT "UNREVIEWED" ─────────────────────────────────
    MEASURED DEFECT (triaged from an independent finding, 2026-09-23). `review_index` reads a
    BOUNDED window (72h by default) while `anomalies_detailed` has NO time bound -- it returns the
    newest N rows whatever their age. A row older than the window therefore finds no match in the
    index and was labelled `review_state: ""`, which reads as "nobody has looked at this".

    That label is a claim about the operator's work, and it can be false: the review may exist and
    simply fall outside the window. The consequence is an analyst re-triaging an alert that was
    already dispositioned, and losing trust in the queue when they find the notes elsewhere.

    So a row whose window_start predates the index is marked REVIEW_STATE_UNKNOWN instead. The
    caller passes `covered_since` -- the index's own lower bound -- so this function never has to
    guess the window, which is what would let the two drift apart again.
    """
    for row in rows:
        stamp = _parse_stamp(row.get("window_start"))
        key = (stamp, row.get("src_addr"))
        # ── THE COMPARISON MUST BE NAIVE-TO-NAIVE ─────────────────────────────────────────────
        #
        # `_parse_stamp` returns a NAIVE datetime (that is what makes the index keys match, see
        # its own note), while the bound this function is handed is timezone-AWARE. Comparing them
        # raises TypeError -- and this is the THIRD time this project has hit the same naive/aware
        # mismatch, so it is handled by normalising rather than by hoping.
        #
        # The failure mode if it is not: the exception propagates out of attach_reviews into the
        # route's handler, which reports "cannot read the anomalies", so a WORKING view looks
        # broken and the real cause is a comparison in the merge step.
        bound = covered_since
        if bound is not None and bound.tzinfo is not None:
            bound = bound.replace(tzinfo=None)
        if bound is not None and stamp is not None and stamp < bound:
            # Older than what the index could possibly contain: unknowable, not unreviewed.
            row["review_state"] = REVIEW_UNAVAILABLE
            row["review_note"] = (
                "older than the review history this view reads, so a review may exist without "
                "being shown here"
            )
            row["reviewed_at"] = None
            _attach_ownership(row)
            continue
        found = idx.get(key)
        if found is not None:
            row["review_state"] = found["state"]
            row["review_note"] = found["note"]
            row["reviewed_at"] = _json_safe_stamp(found.get("reviewed_at"))
        else:
            row["review_state"] = "" if error is None else REVIEW_UNAVAILABLE
            row["review_note"] = ""
            row["reviewed_at"] = None
        _attach_ownership(row)
    return rows


def _attach_ownership(row: dict) -> None:
    """The triage contract's owner + matched-rule fields (BF-12), DERIVED from the detector
    registry the same way the alert gate reads it -- one table, so a row can never claim an
    owner the pager does not honour."""
    from weirvern import detector_registry  # noqa: PLC0415

    owner, rule = detector_registry.row_ownership(str(row.get("detected_by_models") or ""))
    row["owner"] = owner
    row["matched_rule"] = rule


def _json_safe_stamp(value):
    if isinstance(value, datetime.datetime):
        return value.isoformat()
    return value


_INTERFACES_CACHE: list[str] | None = None
# Software interfaces are not "a sensor's NICs" to any operator: veth pairs, cni/flannel/docker
# plumbing and bridges are noise on every box that runs containers. Everything else is kept as
# reported -- the sensor's own network namespace is what it can actually see.
_SOFTWARE_IFACE_PREFIXES = ("veth", "cni", "flannel", "docker", "br-", "cali", "tunl", "virbr")


def sensor_interfaces() -> list[str]:
    """The interfaces this process can see, cached. Every heartbeat writer calls this (the
    hub's worker, the weirling agents, the final beats) so no writer can silently blank a
    sensor's NICs. Never raises: a sensor that cannot report its NICs must still capture."""
    global _INTERFACES_CACHE
    if _INTERFACES_CACHE is None:
        try:
            import socket as _socket
            names = {name for _, name in _socket.if_nameindex()}
            _INTERFACES_CACHE = sorted(n for n in names
                                       if n != "lo" and not n.startswith(_SOFTWARE_IFACE_PREFIXES))
        except Exception:  # noqa: BLE001
            _INTERFACES_CACHE = []
    return _INTERFACES_CACHE


def heartbeat(client, *, sensor_id: str, mode: str, iface: str = "", segment: str = "",
              hosts: int = 0, mappings: int = 0, running: bool = False,
              uptime_s: float = 0.0, restores: int = 0, refreshes: int = 0,
              failures: list[str] | None = None,
              capture_loss_pct: float | None = None,
              packets_recv: int | None = None,
              packets_dropped: int | None = None,
              host_stats: str = "",
              interfaces: list[str] | None = None,
              channel_active: bool | None = None,
              channel_upstream: str = "",
              channel_downstream: str = "",
              channel_bridge: str = "") -> bool:
    """Write one heartbeat row. Returns whether it landed.

    Never raises: a sensor that cannot report its status must still capture traffic. The
    failure mode of a missing heartbeat is a dashboard that says "unknown", which is
    recoverable; the failure mode of an exception here is a dead sensor.

    `channel_active` IS TRI-STATE: True/False are measurements, None means this agent did not
    report a channel at all. Storing None as 0 would let an old agent's silence read as a
    measured "the bridge is off", which is the reassuring-render defect in column form.
    """
    try:
        client.insert(
            "weirvern.sensor_status",
            [[sensor_id, mode, iface, segment, int(hosts), int(mappings),
              1 if running else 0, float(uptime_s), int(restores), int(refreshes),
              list(failures or []), datetime.datetime.now(datetime.UTC),
              # None stores as NULL and means NOT MEASURED. It must not become 0.0: 0.0
              # means "measured, nothing lost", so a sensor with no capture_loss.log would
              # read as a perfect one.
              None if capture_loss_pct is None else float(capture_loss_pct),
              _opt_count(packets_recv), _opt_count(packets_dropped),
              str(host_stats or ""),
              [str(n) for n in (interfaces or [])],
              # Tri-state: None stores as NULL (not measured), True/False as 1/0.
              (None if channel_active is None else (1 if channel_active else 0)),
              str(channel_upstream or ""), str(channel_downstream or ""),
              str(channel_bridge or "")]],
            column_names=["sensor_id", "mode", "iface", "segment", "hosts", "mappings",
                          "running", "uptime_s", "restores", "refreshes", "failures",
                          "ts",
                          # NEW COLUMNS GO LAST, so the positional list above cannot
                          # misalign against a reader or table that predates them.
                          "capture_loss_pct", "packets_recv", "packets_dropped",
                          "host_stats", "interfaces",
                          "channel_active", "channel_upstream", "channel_downstream",
                          "channel_bridge"],
        )
        return True
    except Exception as exc:  # noqa: BLE001
        logger.debug("heartbeat write failed: %s", exc)
        return False
