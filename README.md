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
