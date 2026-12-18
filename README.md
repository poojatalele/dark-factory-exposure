# Dark Factory: Exposure track

Team: Pooja Talele, Kapil Jeswani, Gaurav Rozatkar
Track: exposure. Stage reached: 4 of 4, and the shipped isolated checks pass on every stage.

One human message started the run (23:42 CET, 17 Dec). Four Band Desktop seats then
planned, built, reviewed and verified all four stages, and the lead posted the final
report at 01:54. The run took 2 h 12 min.

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | The factory: seats, setup, design choices, costs, failures and how it catches a bad result |
| `mandates/` | One mandate per seat: `lead`, `builder`, `reviewer` and `verifier` |
| `stage-1/` … `stage-4/` | One complete, buildable service per stage, each with a `Dockerfile` and `RUN.md` |
| `ledger/stage-N.md` | The lead's requirement ledger: every spec requirement, its owner, status and evidence, plus substitutions |
| `acceptance/stage-N/` | The verifier's black-box acceptance cases, scripts and screenshots (stage 2 UI at 390 and 1280 px) |
| `reviews/` | The reviewer's and lead's review checks (fuzz, volume and target tests) |
| `room.json` | The full Band room, downloaded unchanged |
| `usage.json` | Token usage of the Claude Code seats in this run (`harness usage`) |

To run a stage, follow `stage-N/RUN.md` (`docker build` and `docker run` from the stage folder).
