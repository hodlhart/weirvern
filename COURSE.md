# INF601 - Advanced Programming in Python
# Samuel Hart
# Final Project

This file records the INF 601 Advanced Programming in Python requirements for the final project.
The product README covers the software itself.

## The project

Weirvern is a network detection and enforcement console: a Flask app, a ClickHouse database, a
dashboard, a sensor fleet, and two agentic pieces, the `fathom` MCP server and the `threat-hunt`
skill. It reads NetFlow, Zeek, DNS and JA4 metadata, explains every alert with the measurements
behind it, and can enforce a decision inline or by ARP.

## Where this came from

Weirvern is a generational improvement on FlowForge, a network-flow program I wrote completely
before this one. FlowForge started as a single-process tool for reading NetFlow records and
answering which host changed its behaviour and what it talked to. It proved that flow metadata
could carry a detection story, but every layer above the flow table was manual: one collector, one
machine, no fleet, no evidence trail, no enforcement.

Weirvern keeps the premise and rebuilds the system. The flow table now feeds five independently
trained detectors, a per-host adaptive baseline, a fused verdict and a ripple layer that groups
evidence into incidents. The console shows the measurements behind every alert, the sensor fleet
can sit on several segments, and the Sluice Gate can enforce a decision inline or by ARP. This is a
ground-up generation beyond FlowForge, not a fork.

## The graded surface

- **Flask app:** `/login`, `/register`, `/home` and `/block`, with a session and CSRF on every form.
- **Registration:** self-registration is open, but a new account stays pending until an admin
  approves it from **Settings -> Users**. The seeded demo admin is already approved.
- **Form:** the block form writes a rule and is audited.
- **Database:** the ClickHouse schema, the demo seeder, and the data the console reads.
- **Dashboard:** the console home renders from live API payloads.
- **Agentic pieces:** `fathom` (MCP server, ten tools) and `threat-hunt` (the investigation skill).

## Instructor feedback applied

Dr. Zeller, on the Week 13 outline: the project is "by far the most ambitious outline" and "well
beyond the baseline"; both graduate agentic components are present; the read/operator/admin token
model is "a nice touch". His advice was to protect the graded core: "the gradeable surface is the
Flask app (register/login plus a form), the database, the dashboard, and the two agentic pieces
demonstrated live. Keep those rock-solid and don't let the detection engine crowd them out. Seed it
with replayed captures so the demo is reproducible and exposes no live traffic."

What changed because of it:

1. The demo leads with the graded core: registration and login, then the block form, then the
   dashboard, and only then the agent. The detection engine is frozen for the demo.
2. The agentic pieces are run, not described. Claude Code drives `fathom` against the deployed
   console, and `threat-hunt` runs the investigation procedure over it.
3. The demo data is seeded, not live. The console holds the published demo seed, entirely in the
   documentation ranges.
4. The deployment shape follows the environment. The class server cannot run Kubernetes, so the
   hub runs natively and the sensor half is documented as the Kubernetes path.

## AI Usage

The policy asks for three things: what the AI did, what I wrote, and what I changed in its output.

**What the AI did.** Claude Code scaffolded most of the Weirvern package: the ClickHouse mappers,
the detector modules, the Flask routes, the console's JavaScript views, and a large share of the
test suite. Hermes, a separate agent, ran the audits that produced the defect list, wrote the
review reports, and made the commits after re-checking each claim against the source. Fathom's
server and client were written with Claude Code against the console API, then corrected against it.
In the live demo the agent listed the seeded findings, read `server.py` to confirm what the two
numeric columns meant instead of guessing, and ranked the two incident hosts from the ripple
evidence.

**What I wrote or decided by hand.** The project is my design, and its foundation is mine outright.
I built FlowForge, my INF 678 project, from scratch across the v14 to v19 iterations: the GoFlow2
collector into ClickHouse, the scikit-learn ensemble that scored the flows, and the Pushover
alerting path. Every major feature in Weirvern started as my idea, and I directed the build-out:
the Normalize feature, the Network tab and its diagrams, bringing sFlow in alongside NetFlow, the
DNS and Zeek telemetry, the Sluice Gate, the weirlings, the asset inventory, and the ARP-based
in-path enforcement. I chose which telemetry the system collects (NetFlow, Zeek, DNS and JA4
fingerprints, never payloads), the five-detector ensemble and what each detector scores, the scope
model that decides which addresses count as ours, the read/operator/admin boundary, and the rule
that a model may propose a block but a person applies it. The mTLS gateway for the weirlings is
mine as well: one-time enrollment tokens, a per-sensor client certificate, and no database
credential on the sensor. I have refined all of it over months against the lab. The model
implemented against those decisions; where it drafted code, I reviewed it and kept or rejected it.

**What I changed in the AI's output.** Every claim in the audit reports was re-checked before it
was committed, and several were wrong on the first pass. Measured examples: a liveness check that
asserted a log grew continuously when it was written once at startup; a probe that counted its own
command line and never reported zero; a CI manifest gate that had never run because the checksum
file named a different archive than the one downloaded. Each was caught by testing the instrument,
not by reading the code. The deployment added three more: an edge that reported its own hop as
http and looped the browser, a CDN that refused the agent client's default signature with a bare
403, and an evidence query that turned a timestamp with microseconds into an empty window.

Every AI-generated change was reviewed, run and verified before commit. No AI system had
unsupervised write access to the repository.

## Demo notes

- Seed: `weirvern demo-seed --scope`.
- Sign in with the seeded demo admin.
- The MCP live check serves ten tools and answers eight checks against the console.
- A loch sensor's channel column reports its runtime state. A plan pair is declared but not active
  until the sensor brings the bridge up.
