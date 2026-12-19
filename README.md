# Dark Factory: Exposure track

Team: Pooja Talele, Kapil Jeswani, Gaurav Rozatkar
Track: exposure. Stage reached: 4 of 4, and the shipped isolated checks pass on every stage.

One human message started the run (16:02 CET, 18 Dec). No human message followed it.
Four Band Desktop seats planned, built, reviewed and verified all four stages, and the lead
posted the final report at 00:00 (19 Dec). The run took 7 h 58 min.

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | The factory: seats, setup, design choices, costs, failures and how it catches a bad result |
| `mandates/` | One mandate per seat: `lead`, `builder`, `reviewer` and `verifier` |
| `stage-1/` … `stage-4/` | One complete, buildable service per stage, each with a `Dockerfile` and `RUN.md` |
| `ledger/stage-N.md` | The lead's requirement ledger: every spec requirement, its owner, status and evidence, plus substitutions |
| `acceptance/stage-N/` | The verifier's black-box acceptance cases, verdict reports, scripts and screenshots |
| `room.json` | The full Band room, downloaded unchanged |
| `usage.json` | Token usage of the Claude Code seats in this run (`harness usage`) |

To run a stage, follow `stage-N/RUN.md` (`docker build` and `docker run` from the stage folder).

## Evidence at a glance

| What | Where |
|---|---|
| The dispatch and every handoff | `room.json` (full Band room export, unchanged) |
| Reviewer out of quota, lead reassigns its fix (23:14) | `ledger/stage-4.md`, `ledger/salvage-s4-planner.patch` |
| Stage 4 rejected (50 concurrent reads at 1.16 s), then fixed | `acceptance/reports/s4/bbca517/verdict.md` |
| Final stage 4 acceptance | `acceptance/reports/s4/b2a5330/verdict.md` |
| Dashboard screenshots and verdict (phone and desktop) | `acceptance/reports/s2/` |
| Token usage of the Claude Code seats | `usage.json` |
