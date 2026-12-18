# Dark Factory · Exposure

Exposure is a patch-planning service. It tracks what each deployment runs, identifies the published vulnerabilities it is exposed to, and recommends upgrades that fit its maintenance windows. The fleet dashboard is available from stage 2 onward.

**Team** · Pooja Talele, Kapil Jeswani, and Gaurav Rozatkar  
**Event** · [Starfield Labs × BAND Dark Factory Hackathon](https://starfieldlabs.ai/ai-hackathons/dark-factory-hackathon)

## What this repository records

This repository contains the Dec 17–18 run. Four BAND Desktop seats planned, implemented, reviewed, and independently verified four cumulative stages. The recorded run took **2 h 12 min**, from the initial dispatch at 23:42 CET to the final report at 01:54 CET. The run reached stage 4 on the shipped isolated checks.

During stage 3, the reviewer session ended and the room was silent for 45 minutes. A human prompted the lead to continue. The lead reassigned the planner to the builder, and the verifier independently checked the result. The [stage 3 ledger](ledger/stage-3.md#substitution-record) and [room export](room.json) record the intervention and recovery.

## Run Exposure locally

Build and start stage 4 with Docker from the repository root.

```sh
docker build -t exposure-s4 stage-4
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-s4-data:/data exposure-s4
```

With the container running, check `http://localhost:8080/health` or open the [dashboard](http://localhost:8080/dashboard) in a browser. Use the stage-specific instructions to reproduce an earlier snapshot.

[Stage 1](stage-1/RUN.md) · [Stage 2](stage-2/RUN.md) · [Stage 3](stage-3/RUN.md) · [Stage 4](stage-4/RUN.md)

## Factory and evidence

| Path | What to look for |
|---|---|
| [Factory guide](FACTORY.md) | Seat setup, review workflow, measured delivery time, model usage, and lessons from the run |
| [Seat mandates](mandates/) | Standing instructions for the lead, builder, reviewer, and verifier |
| [Requirement ledgers](ledger/) | Requirement ownership, acceptance evidence, and substitutions by stage |
| [Acceptance evidence](acceptance/) | Black-box cases and measurements, including [phone and desktop dashboard screenshots](acceptance/stage-2/screenshots/) |
| [Review evidence](reviews/) | Findings from the reviewer and lead |
| [Room export](room.json) and [model usage](usage.json) | BAND handoffs, decisions, and Claude Code token usage |

The [official kickoff kit](https://github.com/band-ai/starfield-buildathon-2026) contains the Exposure specs, participant guide, and shipped harness. The [stage 4 ledger](ledger/stage-4.md#outcome-lead) records the first run’s 0.95–1.00 s burst at maximum volume against the 1 s response-time limit.
