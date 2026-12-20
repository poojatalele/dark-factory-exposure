# The factory

A four-seat band in Band Desktop. One human dispatch per run names the track, the spec
folder, the result repository and the harness command. The mandates do the rest. The
mandates name no track vocabulary, so another team can point them at any staged spec.

## Seats

| Seat | Harness | Model | Effort | Owns |
|---|---|---|---|---|
| lead | Claude Code | claude-sonnet-5-5 | high | Requirement ledger, work split, handoffs, reviewing the reviewer's build items, closing stages |
| builder | Claude Code | claude-sonnet-5-5 | medium | The core service of each stage; fast local tests only |
| reviewer | Antigravity (ACP) | gemini-4-hydrogen | high | Plan and code review row by row against the ledger; builds separable components behind a clear interface (the planner) |
| verifier | Claude Code | claude-sonnet-5-5 | medium | Acceptance cases written from the spec before the code, black-box tests of the running container, browser screenshots, the isolated harness. Never reads the source |

Separation of duties: the seat that wrote a change never gives its only review or acceptance.
The lead reviews whatever the reviewer builds.

## Setup (another team can repeat this)

1. Band Desktop → Agents: create `lead`, `builder` and `verifier` on the Claude Code runtime,
   permission mode "bypass permissions", working directory = the folder that holds the
   result repositories. Create `reviewer` on the Google Antigravity ACP runtime with no arguments.
2. Set the owner instructions of each Claude Code seat to its mandate:
   `band agent instructions set --as <owner>/<seat> --instructions-file mandates/<seat>.md`.
   ACP seats cannot take owner instructions, so the lead's first handoff tells every seat to
   read its own mandate file in the repository. That is why the mandates are also committed.
3. We ran the Claude seats through a small launcher script that selects our Claude Max
   account, disables the claude.ai connectors (fewer tool tokens per request) and runs Claude
   Code with `--disable-slash-commands`, so no global skill or slash command reaches a seat:
   the mandates are the only instructions. No API keys live in the repository.
4. Create a fresh repository holding only `mandates/`, create a room with the four seats, and
   send the dispatch to the lead (one message: track, spec paths, repository path, harness command,
   folder layout).

## Design choices and why

- **Requirement ledger first.** The lead turns each spec into numbered rows (MUST/SHOULD,
  owner, evidence). Every review and acceptance cites rows, so "done" is checkable, not a feeling.
- **Full spec in every handoff.** Seats never read "the room"; each stage handoff pastes the
  complete stage specification verbatim (stage 4: one message with the whole spec).
- **Verifier never reads the code.** It writes acceptance cases from the spec in parallel with
  the build, then tests only the running container. It caught timing and volume failures that
  unit tests missed.
- **Parallel work behind interfaces.** The builder owns the service; the reviewer builds the
  decision component (the planner) behind an interface the lead fixes. Both proceed at once.
- **The lead watches its own team.** After each handoff the lead stays in its turn, waits a few
  minutes, and re-reads the room and the repository log. A seat that is silent or out of quota
  gets one reminder, then its item is reassigned with a committed salvage patch and a ledger
  record (original owner, substitute, commits, independent reviewer). No human nudge is needed.
- **Pace and budget rules.** At most two review rounds per item; close a stage once every MUST
  row passes and the isolated check claims it; long evidence goes in committed files, not the room.
- **Model choice.** Sonnet for all Claude seats including the lead: the practice run with an Opus
  lead used most of a 5-hour subscription window on one stage. Gemini on the reviewer seat gives
  a second model family a say on every change.

## Measured cost and time (judged run)

- Delivery time: 16:02 (18 Dec) → 00:00 (19 Dec) CET, 7 h 58 min for stages 1 to 4.
  Stage 1 closed 17:08, stage 2 21:13, stage 3 22:33, stage 4 00:00. The laptop slept from about
  17:30 to 21:08 during stage 2 (the lead's final report records it), so about 3.5 h of the 7 h 58 min
  was the machine asleep, not the agents working.
- Claude Code seats (`usage.json`, 3 sessions, claude-sonnet-5-5): 622,102 output tokens,
  1,690 uncached input, 146.1 M cache-read and 2.86 M cache-write tokens. Run on a Claude Max
  subscription, no metered API spend.
- Reviewer (Antigravity, gemini-4-hydrogen): not covered by `harness usage`. It ran on a Google AI
  Pro subscription and reached that plan's usage limit during stage 4.
- Commits by seat: verifier 21, builder 20, reviewer 11, lead 9.

## How the factory catches a bad result

- Stage 1: a skewed-release volume case (row 10) was over the latency budget; the
  reviewer precomputed release coverage masks before acceptance.
- Stage 3: the reviewer reworked the dependency solver after Rule 4 lockstep failures
  (rows 73, 137, 139, 149) before acceptance.
- Stage 4, first verdict: REJECT. At maximum volume 50 concurrent known reads peaked at 1.16 s,
  `as_of` reads at 0.90 s and a 33 MB export at 1.04 s (verifier limit: 70 % of the 1 s spec limit,
  for slower judging hardware); the planner also counted exposures accepted on the plan's day.
  The builder fixed both: reads peak at 0.58 s, export 0.31 s.
- Stage 4, second verdict: REJECT on one row only. With releases concentrated in three packages,
  a lone 36-slot plan took 0.70 s CPU. The builder pruned versions that immovable requirers rule
  out, and the verifier accepted.
- Every stage closed only after the verifier accepted every MUST row on one committed revision,
  reran earlier stages' cases as regression, and the isolated harness claimed the stage.

## What failed and what we changed

- **Seats running out of quota.** Our first toy run used Codex and a free OpenCode model; both hit
  usage limits mid-run and the run stalled after stage 3. We added the "when a seat is unavailable"
  rule (reassign after a limit or two silent reminders, keep separation of duties) and moved to
  subscription seats with headroom.
- **A human nudge invalidated our first full run.** In an earlier full run (17 Dec, 2 h 12 min) the
  reviewer's session was canceled in stage 3 and the room went silent for 45 minutes until one
  human message pointed the lead at its own rule. That is steering, so we discarded the run,
  made the lead re-check silent seats on its own timer, and ran again. This repository is the rerun.
- **Reviewer out of quota in this run.** At 22:42 the reviewer hit its Gemini usage limit with the
  stage-4 planner fix open. The builder flagged it, the lead sent one reminder, then at 23:14
  reassigned the fix to the builder with a salvage patch (`ledger/salvage-s4-planner.patch`) and
  reviewed the builder's diff itself. The substitution is recorded in `ledger/stage-4.md`.
- **Over-polishing.** The Opus-led practice run spent over 5 hours on stage 1 chasing planner speed
  far past the limit. The pace and budget rules cap review rounds and close a stage as soon as its MUST rows pass.
- **Machine sleep and stale sessions.** The laptop slept during the practice run and old room
  sessions kept respawning. We now keep the machine awake during runs and close other rooms first.
- **Mention format.** Gemini sometimes wrote handles as plain text or sent empty messages; the
  mandates now require real mentions and no empty messages.

## Known limits

- The stricter latency margin (70 % of each limit) made stage 4 take two extra verification rounds;
  stage 2 took about 4 hours, the longest stage.
- The planners bound their search (64 branches in the first phase, 1,000 in the completeness
  phase) to stay inside the response-time limit.
- The reviewer's Gemini usage is not in `usage.json`; `harness usage` reads only Claude Code and
  Codex logs.
