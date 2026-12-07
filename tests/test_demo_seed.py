"""The demo seed must exercise the real mappers, end at now, and refuse a live install.

These tests exist because the seeder has three failure modes that all look like success:

AN EMPTY TABLE THAT NOBODY NOTICES. A seed that writes nothing for `zeek_ssl` renders exactly like a
working seed until someone opens the TLS view, so the row count per table is asserted rather than the
exit code.

TIMESTAMPS THAT MISS THE WINDOW. Every query in the console is `now() - INTERVAL`, so data ending
yesterday fills the tables and shows nothing. The newest row is checked against now.

BYPASSING THE MAPPER. Hand-building rows would make the test pass and leave the layer that actually
breaks untested, so one test replaces a mapper with a sentinel and fails if it is not called.
"""

from __future__ import annotations

import pytest

from weirvern import demo_seed, ingester
from weirvern.clock import utcnow


@pytest.fixture(scope="module")
def data():
    return demo_seed.build(hours=2, hosts=6, seed=7)


def test_every_table_gets_rows(data):
    for table in demo_seed.COLUMNS:
        assert data[table], f"{table} came out empty, and its view would render blank"
    assert len(data["zeek_conn"]) > 100


def test_every_row_matches_its_table_width(data):
    """An arity mismatch is an insert error at demo time, which is the worst moment to find it."""
    for table, rows in data.items():
        width = len(demo_seed.COLUMNS[table])
        for row in rows:
            assert len(row) == width, f"{table}: got {len(row)} values for {width} columns"


def test_the_newest_row_lands_inside_the_console_window(data):
    """Data ending yesterday is the defect this tool exists to prevent."""
    newest = max(row[0] for row in data["flows"])
    age = (utcnow() - newest).total_seconds()
    assert -60 <= age <= 900, f"newest flow is {age:.0f}s from now; a 6h window may not see it"


def test_the_oldest_row_is_about_the_requested_span_back(data):
    oldest = min(row[0] for row in data["flows"])
    span_h = (utcnow() - oldest).total_seconds() / 3600
    assert 1.5 <= span_h <= 2.1, f"asked for 2 hours, oldest row is {span_h:.1f}h back"


def test_the_records_go_through_the_REAL_mappers(monkeypatch):
    """The point of the tool. If it stops calling the mapper, it is a row dumper and this fails."""
    calls = {"n": 0}
    real = ingester.map_zeek_conn

    def counting(rec):
        calls["n"] += 1
        return real(rec)

    monkeypatch.setattr(ingester, "map_zeek_conn", counting)
    demo_seed.build(hours=1, hosts=3, seed=3)
    assert calls["n"] > 10, f"map_zeek_conn was called {calls['n']} times: rows are being hand-built"


def test_the_beacon_is_present_in_every_window(data):
    """A steady small beacon is the anomaly a volume baseline will NOT catch, so the demo needs it."""
    beacon_rows = [row for row in data["zeek_conn"] if demo_seed.BEACON_TARGET in str(row)]
    windows = {str(row[0])[:16] for row in beacon_rows}
    assert len(beacon_rows) >= 20, f"only {len(beacon_rows)} beacon connections"
    assert len(windows) >= 20, "the beacon does not span the windows"


def test_the_scan_is_high_port_count_and_low_volume(data):
    """The scan must be low bytes per flow, or it is just a busy host."""
    # zeek_conn order: ts, uid, src_addr, src_port, dst_addr, dst_port, proto, service, duration,
    # orig_bytes, ... -- so dst_port is index 5 and orig_bytes is 9. Reading index 4 as the port is
    # how this test first failed, comparing an address with an integer.
    tiny = [row for row in data["zeek_conn"] if int(row[9]) <= 40 and int(row[5]) >= 20]
    assert tiny, "no scan-shaped rows: high destination port with almost no bytes"


def test_the_flow_view_and_the_zeek_view_agree_on_volume(data):
    """A demo where the two channels contradict each other reads as a product defect, not a seed.

    Compared over EVERY row, not the first 200: flows now carry one record per direction, so the
    first 200 flow rows are 100 conversations and the first 200 Zeek rows are 200. Summing the two
    channels in full is the only comparison that means anything; bytes must match exactly because
    the forward record carries orig and the reverse carries resp.
    """
    zeek = sum(int(row[9]) + int(row[10]) for row in data["zeek_conn"])
    flows = sum(int(row[10]) for row in data["flows"])
    assert flows == zeek, (
        f"the two channels disagree about volume: zeek {zeek}, flows {flows}"
    )


def test_the_seed_is_reproducible():
    a = demo_seed.build(hours=1, hosts=4, seed=99)
    b = demo_seed.build(hours=1, hosts=4, seed=99)
    assert a["zeek_conn"][:50] == b["zeek_conn"][:50], "the same seed produced different data"


# ── inserting, and refusing to seed a live install ──────────────────────────────────────────

class _Result:
    def __init__(self, rows):
        self.result_rows = rows


class _Client:
    """A database stand-in.

    It answers the seeder's OWN question with a row count and everything else with no rows, because
    the seed now also writes blocks, a proposal and an inventory, and those stores read before they
    write. Returning the traffic count for every query made `load_sources` index into a one-column
    row and raised, which is the fake being wrong rather than the product.
    """

    def __init__(self, live_rows=0):
        self.live_rows = live_rows
        self.inserts = []
        self.queries = []

    def query(self, sql, parameters=None):
        self.queries.append(" ".join(str(sql).split()))
        if "FROM weirvern.flows" in str(sql) and "count()" in str(sql):
            return _Result([(self.live_rows,)])
        return _Result([])

    def insert(self, table, rows, column_names=None):
        self.inserts.append((table, len(rows), list(column_names or [])))
        return len(rows)


def test_insert_all_names_the_columns_and_reports_real_counts(data):
    client = _Client()
    written = demo_seed.insert_all(client, data)

    assert written["zeek_conn"] == len(data["zeek_conn"])
    for qualified, count, columns in client.inserts:
        bare = qualified.split(".", 1)[-1]
        assert count > 0
        assert columns == demo_seed.COLUMNS[bare], f"{bare} inserted with the wrong column order"


def test_an_empty_table_is_reported_rather_than_skipped_silently():
    client = _Client()
    written = demo_seed.insert_all(client, {"zeek_conn": [], "zeek_dns": [[1] * 12]})
    assert written["zeek_conn"] == 0
    assert not any(t == "weirvern.zeek_conn" for t, _n, _c in client.inserts)


def test_a_live_install_is_refused_without_force(monkeypatch):
    client = _Client(live_rows=5_000)

    class _CM:
        def __enter__(self):
            return client

        def __exit__(self, *a):
            return False

    monkeypatch.setattr("weirvern.db.connect", lambda settings, **k: _CM())
    monkeypatch.setattr("weirvern.config.get_settings", lambda: object())

    code = demo_seed.main(["--hours", "1", "--hosts", "3"])
    assert code == 2, "a seed ran against an install with recent flow data"
    assert not client.inserts, "it refused in words but wrote anyway"


def test_force_overrides_the_refusal(monkeypatch):
    client = _Client(live_rows=5_000)

    class _CM:
        def __enter__(self):
            return client

        def __exit__(self, *a):
            return False

    monkeypatch.setattr("weirvern.db.connect", lambda settings, **k: _CM())
    monkeypatch.setattr("weirvern.config.get_settings", lambda: object())

    # --traffic-only: this test is about the REFUSAL being overridable, not about the full demo
    # (fleet, assets, detector run), which needs a real client and a writable MODEL_DIR. The
    # seeded tables above are the evidence that force got past the guard.
    code = demo_seed.main(["--hours", "1", "--hosts", "3", "--force", "--traffic-only"])
    assert code == 0
    written = {table.split(".", 1)[-1] for table, _n, _c in client.inserts}
    missing = set(demo_seed.COLUMNS) - written
    assert not missing, f"the seed skipped these data tables: {sorted(missing)}"
    # And the test-drive surfaces beyond the raw data.
    assert "sluice_rules" in written and "block_proposals" in written


def test_dry_run_writes_nothing(monkeypatch):
    def explode(*a, **k):
        raise AssertionError("dry run connected to the database")

    monkeypatch.setattr("weirvern.db.connect", explode)
    assert demo_seed.main(["--hours", "1", "--hosts", "2", "--dry-run"]) == 0


def test_the_flow_row_names_every_column_the_schema_needs():
    """A column with no value must FAIL, not quietly insert zero.

    The seeder assembles flow rows by key, so this is what stops a future schema addition from
    producing a silent 0 in a column nobody meant to leave at zero.
    """
    from datetime import datetime

    row = demo_seed._flows_row(0.0, "192.0.2.10", "198.51.100.10", 443, 100, 200)
    row["timestamp"] = row["time_flow_start"] = row["time_flow_end"] = datetime.now()
    missing = [c for c in demo_seed.COLUMNS["flows"] if c not in row]
    assert not missing, f"_flows_row leaves these columns to a default: {missing}"
    # and the assembled rows carry real values for all of them
    data = demo_seed.build(hours=1, hosts=2, seed=5)
    width = len(demo_seed.COLUMNS["flows"])
    assert all(len(r) == width for r in data["flows"])
    assert all(v is not None for r in data["flows"] for v in r), "a flow value came out None"

# --- the demo has to be demonstrable, not just populated -------------------------------------
#
# A seed that fills every table and leaves the Ripples card empty is the failure these cover. Two
# separate reasons for that, and both used to be invisible:
#
#   NO SCOPE.    Seeded hosts live in 192.0.2.0/24. With no monitored network covering it every
#                seeded host is a peer, the evidence pass measures nothing for them, and the card
#                reports a scope reason. A correct absence that looks exactly like a broken feature.
#
#   NO HISTORY.  The 1h scale needs MIN_BASELINE_SAMPLES windows of the host's own past, about 30
#                hours, so a short seed cannot produce evidence however many rows it writes.


class _FakeClient:
    """Enough of a client to let the helpers read a scope list and record a write."""

    def __init__(self, nets=()):
        self.nets = list(nets)
        self.inserted = []

    def query(self, sql, *_args, **_kwargs):
        rows = [[net] for net in self.nets]

        class _Result:
            result_rows = rows

        return _Result()

    def insert(self, table, rows, **_kwargs):
        self.inserted.append((table, rows))


def test_the_default_span_can_produce_evidence():
    """The default must clear the 30-hour floor, or `weirvern demo-seed` ships a broken demo."""
    assert demo_seed.DEFAULT_HOURS >= 30, (
        "the default seed is shorter than the evidence floor, so the Ripples card renders empty"
    )


def test_a_covered_scope_is_reported_and_not_rewritten(capsys):
    client = _FakeClient(nets=["10.10.0.0/24", "192.168.20.0/24", "172.16.30.0/24",
                               "198.51.100.0/24"])
    demo_seed._report_scope(client, declare=False)
    out = capsys.readouterr().out
    assert "is monitored" in out
    assert client.inserted == [], "a covered scope must not be written again"


def test_an_uncovered_scope_warns_and_writes_nothing(capsys):
    """The scope table decides what the scanner may touch. A seeder must not widen it on its own."""
    client = _FakeClient(nets=["198.51.100.0/24"])
    demo_seed._report_scope(client, declare=False)
    out = capsys.readouterr().out
    assert "WARNING" in out
    assert "--scope" in out, "the warning has to name the flag that fixes it"
    assert client.inserted == [], "widening scope has to be asked for by name"


def test_declaring_the_scope_writes_it_when_asked(capsys):
    # The DMZ is already monitored in this fake, so the three client sites are the ones declared.
    client = _FakeClient(nets=["198.51.100.0/24"])
    demo_seed._report_scope(client, declare=True)
    out = capsys.readouterr().out
    assert "declared 10.10.0.0/24" in out
    assert "declared 192.168.20.0/24" in out
    assert "declared 172.16.30.0/24" in out
    assert len(client.inserted) == 3
    for table, rows in client.inserted:
        assert table == "weirvern.network_scopes"
        assert rows[0][2] in ("internal", "vpn"), "the label is a closed vocabulary"
        assert "demo" in rows[0][5], "the description is where the synthetic origin belongs"
        assert rows[0][3] == 1, "a demo scope has to be monitored to be attributed at all"


def test_a_short_seed_says_why_the_evidence_is_empty(capsys, monkeypatch):
    """An empty result has to name the floor, not render as a silent zero."""
    from weirvern.models import ripple_evidence

    monkeypatch.setattr(ripple_evidence, "run", lambda _c: {"rows": 0, "hosts": 0,
                                                            "channels": 0, "scales": []})
    demo_seed._run_evidence(_FakeClient(), hours=6)
    out = capsys.readouterr().out
    assert "no scale is measurable from 6h" in out
    assert "30 hours" in out, "the message must say what the actual limit is"


def test_a_measured_pass_reports_what_it_measured(capsys, monkeypatch):
    from weirvern.models import ripple_evidence

    monkeypatch.setattr(ripple_evidence, "run", lambda _c: {"rows": 144, "hosts": 18,
                                                            "channels": 4, "scales": ["1h"]})
    demo_seed._run_evidence(_FakeClient(), hours=144)
    out = capsys.readouterr().out
    assert "144 row(s)" in out and "18 host(s)" in out and "scales 1h" in out


def test_a_failed_evidence_pass_does_not_lose_the_seed(capsys, monkeypatch):
    """The rows are already written; a measurement failure must not look like a failed seed."""
    from weirvern.models import ripple_evidence

    def boom(_client):
        raise RuntimeError("clickhouse unavailable")

    monkeypatch.setattr(ripple_evidence, "run", boom)
    demo_seed._run_evidence(_FakeClient(), hours=144)
    out = capsys.readouterr().out
    assert "pass failed" in out and "clickhouse unavailable" in out

def _flow_windows(data, host):
    """The five-minute window starts for one host, taken from its flow rows."""
    return sorted({
        dict(zip(demo_seed.COLUMNS["flows"], row, strict=True))["time_flow_start"]
        for row in data["flows"]
        if dict(zip(demo_seed.COLUMNS["flows"], row, strict=True))["src_addr"] == host
    })


def _per_window(data, table, host_field, time_field, windows, host):
    """Count rows into the window that CONTAINS each row's timestamp.

    A Zeek event time is an instant inside a window and never equals its start, so matching rows to
    windows by timestamp equality counts one per row and makes every comparison built on it
    vacuous. That is not hypothetical: it is how an earlier version of these tests passed with the
    plant deleted.
    """
    from collections import Counter
    from datetime import timedelta

    counts = Counter()
    for row in data[table]:
        rec = dict(zip(demo_seed.COLUMNS[table], row, strict=True))
        if rec[host_field] != host:
            continue
        for start_at in reversed(windows):
            if start_at <= rec[time_field] < start_at + timedelta(minutes=5):
                counts[start_at] += 1
                break
    return [counts.get(w, 0) for w in windows]


def test_a_two_host_seed_does_not_raise():
    """The anomaly roles are positional, and a small smoke seed used to crash on the third one."""
    data = demo_seed.build(hours=1, hosts=2, seed=3)
    assert data["flows"], "a two-host seed produced no flows at all"


def test_a_reply_is_stamped_after_its_request(data):
    """The Flows tab shows one newest-first page, so the two halves need distinct times.

    When both halves carried the window-start timestamp, the tie order left the last-written
    replies on top and the page read as almost all replies even though both directions existed.
    The pair's own time plus the reply's half-second offset is the fix; this asserts a matching
    reverse pair carries the later timestamp.
    """
    fields = demo_seed.COLUMNS["flows"]
    by_key: dict[tuple, list[dict]] = {}
    for row in data["flows"]:
        flow = dict(zip(fields, row, strict=True))
        key = (flow["src_addr"], flow["src_port"], flow["dst_addr"], flow["dst_port"],
               flow["proto"], flow["time_flow_start"])
        by_key.setdefault(key, []).append(flow)

    for row in data["flows"]:
        flow = dict(zip(fields, row, strict=True))
        reverse_key = (flow["dst_addr"], flow["dst_port"], flow["src_addr"], flow["src_port"],
                       flow["proto"], flow["time_flow_start"])
        if any(reverse["timestamp"] > flow["timestamp"]
               for reverse in by_key.get(reverse_key, ())):
            return
    pytest.fail("no reply was stamped after its request")


def test_the_final_hour_is_extreme_enough_to_be_an_incident(data):
    """ANOMALY 3 is the only thing here the Ripples card can see, so its shape is a requirement.

    A ripple is two families under p <= 0.01 on one host in one window, and the p-value is
    empirical, so the burst has to beat every hour that host has had. A gentle nudge seeds a demo
    whose flagship card is empty, which is the bug this test exists to prevent.

    The comparison groups the windows into twelves backwards from the end, because that is the hour
    the evidence measures. Bucketing on the clock instead would straddle the burst: a two-hour
    fixture does not begin on an hour boundary, so the last clock hour holds only part of it.
    """
    from collections import Counter

    per_window = Counter()
    for row in data["flows"]:
        flow = dict(zip(demo_seed.COLUMNS["flows"], row, strict=True))
        per_window[(flow["src_addr"], flow["time_flow_start"])] += 1

    rippled = demo_seed._hosts(__import__("random").Random(7), 6)[2]
    windows = sorted(w for (host, w) in per_window if host == rippled)
    assert len(windows) >= 24, "the fixture must be long enough to have a history to beat"

    counts = [per_window[(rippled, w)] for w in windows]
    hours = [sum(counts[i:i + 12]) for i in range(0, len(counts) - 11, 12)]
    assert len(hours) >= 2, "need at least the burst hour and one hour of history"
    final, history = hours[-1], hours[:-1]
    assert final >= 5 * max(history), (
        f"the final hour has {final} flows against a historical max of {max(history)}; "
        "an empirical p-value below 0.01 needs the final hour to beat every window before it"
    )


def test_the_ripple_plant_also_moves_a_second_family(data):
    """Two families have to corroborate, so the burst cannot be flows alone."""
    rippled = demo_seed._hosts(__import__("random").Random(7), 6)[2]
    windows = _flow_windows(data, rippled)
    counts = _per_window(data, "zeek_dns", "src_addr", "ts", windows, rippled)
    hours = [sum(counts[i:i + 12]) for i in range(0, len(counts) - 11, 12)]
    assert len(hours) >= 2, "need the burst hour plus history"
    final, history = hours[-1], hours[:-1]
    burst_floor = int(0.8 * demo_seed.RIPPLE_LOOKUPS_PER_WINDOW * demo_seed.RIPPLE_WINDOWS)
    assert final >= burst_floor, (
        f"the final hour holds {final} lookups, below the {burst_floor} the plant should produce"
    )
    assert final >= 5 * max(history), (
        f"the final hour holds {final} lookups against a historical max of {max(history)}"
    )


def test_the_weird_log_has_a_history_not_only_a_burst(data):
    """A burst from zero is not a spike, it is an unmeasurable channel.

    The evidence builds a baseline only from windows that hold rows, so a channel that never spoke
    is skipped rather than reported. The live site's weird log runs continuously, so the seed needs
    a background before its final hour can mean anything. Without this the notice family silently
    contributes nothing and the demo shows three families where the real deployment shows four.
    """
    rippled = demo_seed._hosts(__import__("random").Random(7), 6)[2]
    windows = _flow_windows(data, rippled)
    counts = _per_window(data, "zeek_weird", "src_addr", "ts", windows, rippled)
    hours = [sum(counts[i:i + 12]) for i in range(0, len(counts) - 11, 12)]
    assert len(hours) >= 2, "need the burst hour plus history"
    assert min(hours[:-1]) > 0, "the earlier hours carry no weird events, so there is no baseline"
    assert hours[-1] >= 5 * max(hours[:-1]), (
        f"the final hour holds {hours[-1]} weird events against a historical max of "
        f"{max(hours[:-1])}"
    )


def test_a_second_host_carries_a_diversity_shaped_incident(data):
    """Two incidents of DIFFERENT shapes show the grouping reads evidence, not a template.

    The first host is a volume burst. This one reaches many destinations and Host headers it has
    never used, so the http family moves through diversity. One shape alone would be a demo that
    cannot tell a threshold from a correlation.
    """
    from collections import Counter

    hosts = Counter()
    for row in data["zeek_http"]:
        rec = dict(zip(demo_seed.COLUMNS["zeek_http"], row, strict=True))
        hosts[rec["src_addr"]] += 1
    assert hosts, "no http rows at all"
    expected_broad = demo_seed._hosts(__import__("random").Random(7), 6)[3]

    distinct_hosts = Counter()
    for row in data["zeek_http"]:
        rec = dict(zip(demo_seed.COLUMNS["zeek_http"], row, strict=True))
        if rec["src_addr"] == expected_broad:
            distinct_hosts[rec["host"]] += 1
    assert len(distinct_hosts) >= 10, (
        f"the diversity host touched only {len(distinct_hosts)} distinct hostnames; the http "
        "channel measures diversity, not volume, so a few repeats would not move it"
    )

# --- the test-drive surfaces: blocks, the inventory, and a decision --------------------------
#
# The seed used to leave Sluice, Approvals and Network empty while filling 300,000 rows. Someone
# taking the product for a test drive reads those empty panels as unfinished features, and a class
# demo cannot tell an empty table from a broken one.


class _RecordingStores:
    """Stands in for the sluice, blocklist, proposal and identity stores, and records the calls."""

    def __init__(self):
        self.rules = []
        self.events = []
        self.gate = None
        self.domains = []
        self.sources_ensured = 0
        self.proposals = []
        self.observations = []
        self.persisted = 0

    def install(self, monkeypatch):
        from weirvern import blocklists, host_identity, proposals, sluice, sluice_store

        rec = self

        class _Rule:
            def __init__(self, rid):
                self.rule_id = rid
                self.origin = "demo-seed"

        def create_rule(_client, **kwargs):
            rec.rules.append(kwargs)
            return _Rule(f"rule-{len(rec.rules)}")

        monkeypatch.setattr(sluice_store, "create_rule", create_rule)
        monkeypatch.setattr(sluice_store, "write_events",
                            lambda _c, evs, **_k: (rec.events.extend(evs), len(evs))[1])
        monkeypatch.setattr(sluice_store, "write_gate_state",
                            lambda _c, sensor, state, **_k: setattr(rec, "gate", (sensor, state)))
        monkeypatch.setattr(blocklists, "add_custom_domain",
                            lambda _c, d, **_k: (rec.domains.append(d), d)[1])
        monkeypatch.setattr(blocklists, "ensure_default_sources",
                            lambda _c: setattr(rec, "sources_ensured", rec.sources_ensured + 1))
        monkeypatch.setattr(proposals, "create_proposal",
                            lambda _c, req: (rec.proposals.append(req),
                                             {"proposal_id": "bp_test"})[1])
        monkeypatch.setattr(host_identity, "record_observation",
                            lambda _c, ts, host, mac, source, raw, **_k:
                            rec.observations.append((host, source, raw)))
        monkeypatch.setattr(host_identity, "build_identity",
                            lambda _c, days=7, **_k: [{"host": "h"}] * 3)
        monkeypatch.setattr(host_identity, "persist",
                            lambda _c, verdicts, **_k: setattr(rec, "persisted", len(verdicts)))
        return sluice


def test_the_seed_leaves_a_traffic_block_and_a_name_block(monkeypatch):
    """Both kinds of block, because "block a host" and "block a name" are different products."""
    rec = _RecordingStores()
    rec.install(monkeypatch)

    made = demo_seed._seed_enforcement(object(), hosts=6, seed=7)

    traffic = [r for r in rec.rules if r.get("src_cidr")]
    names = [r for r in rec.rules if r.get("domain")]
    assert len(traffic) == 1, "a traffic block is missing from the seed"
    assert len(names) == 1, "a DNS block is missing from the seed"
    assert traffic[0]["mode"] == "block" and names[0]["mode"] == "block"
    assert traffic[0]["origin"] == demo_seed.DEMO_ORIGIN
    assert names[0]["domain"] == demo_seed.BEACON_DOMAIN
    assert names[0]["domain"] in rec.domains, "the blocked name is not on the blocklist pane"
    assert made["traffic_rule"] and made["dns_rule"]


def test_the_seed_records_hits_for_both_rules(monkeypatch):
    """A rule with no events reads as a rule that matched nothing, which is a different statement."""
    rec = _RecordingStores()
    rec.install(monkeypatch)

    demo_seed._seed_enforcement(object(), hosts=6, seed=7)

    kinds = {e["kind"] for e in rec.events}
    assert kinds == {"flow", "dns"}, f"the events cover {kinds}, not both kinds of block"
    by_kind = {k: [e for e in rec.events if e["kind"] == k] for k in kinds}
    assert by_kind["flow"] and all(e["dst_addr"] for e in by_kind["flow"])
    assert by_kind["dns"] and all(e["domain"] == demo_seed.BEACON_DOMAIN for e in by_kind["dns"])
    assert rec.gate is not None, "no gate state was written, so the panel cannot say ARMED"
    sensor, state = rec.gate
    assert state.state == "armed"
    assert state.rules_active == 2 and state.rules_total == 2
    assert state.packets_blocked > 0, "the gate reports no blocked packets while writing hits"


def test_the_seed_leaves_a_decision_for_a_person(monkeypatch):
    """The approval path is part of the product; an empty Approvals surface hides it."""
    rec = _RecordingStores()
    rec.install(monkeypatch)

    demo_seed._seed_enforcement(object(), hosts=6, seed=7)

    assert len(rec.proposals) == 1
    assert rec.proposals[0]["host"]
    assert len(rec.proposals[0]["reason"]) >= 20, "a proposal needs a reviewable reason"


def test_the_inventory_is_classified_through_the_real_writer(monkeypatch):
    """The Network and Assets views read a classification, not the traffic tables."""
    rec = _RecordingStores()
    rec.install(monkeypatch)

    classified = demo_seed._seed_identity(object(), hosts=6, seed=7)

    hosts = {h for h, _source, _raw in rec.observations}
    sources = {source for _h, source, _raw in rec.observations}
    assert len(hosts) == 6, f"{len(hosts)} of 6 hosts got an observation"
    assert {"oui", "dhcp_hostname", "software"} <= sources, f"only {sources} were recorded"
    assert rec.persisted == classified > 0


def test_a_rerun_does_not_stack_a_second_block(monkeypatch):
    """Two identical blocks, the second with no hits, reads as a rule that matched nothing."""
    from weirvern import sluice_store

    class _Rule:
        def __init__(self, origin):
            self.origin = origin

    monkeypatch.setattr(sluice_store, "load_all_rules",
                        lambda _c: [_Rule("demo-seed"), _Rule("manual"), _Rule("demo-seed")])
    assert demo_seed._enforcement_exists(object()) == 2

    monkeypatch.setattr(sluice_store, "load_all_rules", lambda _c: [])
    assert demo_seed._enforcement_exists(object()) == 0

def test_the_seed_normalizes_one_real_value(monkeypatch):
    """The normalize surface needs a value the host actually sent, not an invented one.

    A signature naming a value that never appeared filters nothing while looking like it works, and
    the mechanism is the whole point of the surface. So the seeder asks `candidates` and takes the
    most frequent value it is given.
    """
    from weirvern import ripple_signatures

    written = []

    monkeypatch.setattr(ripple_signatures, "candidates",
                        lambda _c, _spec, *, host, start, end, **_k:
                        [{"value": "198.51.100.23", "count": 9},
                         {"value": "203.0.113.90", "count": 41}])
    monkeypatch.setattr(ripple_signatures, "write",
                        lambda _c, rows, **_k: (written.extend(rows), len(rows))[1])

    made = demo_seed._seed_normalization(object(), hosts=6, seed=7)

    assert made, "no signature was created"
    assert len(written) == 1
    entry = written[0]
    assert entry["value"] == "203.0.113.90", "the busiest value is not the one that was taught"
    assert entry["created_by"] == "demo-seed"
    assert entry["reason"] and str(entry["review_after"])
    assert entry["family"], "a signature without its family cannot be read on the page"
    assert entry["host_addr"], "the signature does not name a host"


def test_no_candidate_means_no_signature_rather_than_a_crash(monkeypatch):
    """A channel with nothing to teach must be skipped, not turned into an empty claim."""
    from weirvern import ripple_signatures

    monkeypatch.setattr(ripple_signatures, "candidates", lambda *_a, **_k: [])
    assert demo_seed._seed_normalization(object(), hosts=6, seed=7) == {}


def test_seeded_anomaly_windows_align_with_the_flow_grid(monkeypatch):
    """The evidence pivot opens the anomaly's own window, and the seeder writes flows on
    whole-minute five-minute buckets. A window carrying seconds and microseconds starts after its
    bucket, so the pivot returns the Zeek stages and zero flows (measured on the deployed demo:
    flow_summary all zeros while zeek_conn was full). The seeded windows share the flow grid."""
    from datetime import datetime

    from weirvern import demo_seed

    fixed = datetime(2026, 12, 7, 16, 52, 31, 982000)
    monkeypatch.setattr(demo_seed, "utcnow", lambda: fixed)

    class _Client:
        def __init__(self):
            self.rows = {}

        def insert(self, table, rows, column_names=None):
            self.rows.setdefault(table, []).extend(rows)

        def query(self, *args, **kwargs):
            class _Result:
                result_rows = []
            return _Result()

    client = _Client()
    demo_seed._seed_ml_results(client, hosts=8, seed=1337)

    anomalies = client.rows["weirvern.netflow_anomalies"]
    assert anomalies
    for row in anomalies:
        start, end = row[1], row[2]
        assert (start.second, start.microsecond) == (0, 0), (
            "a seeded anomaly window starts off the flow grid, so the evidence pivot finds no flows")
        assert (end - start).total_seconds() == 300
