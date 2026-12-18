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
   account and disables the claude.ai connectors (fewer tool tokens per request). No API keys
   live in the repository.
4. Create a fresh repository holding only `mandates/`, create a room with the four seats, and
   send the dispatch to the lead (one message: track, spec paths, repository path, harness command,
   folder layout).

## Design choices and why

- **Requirement ledger first.** The lead turns each spec into numbered rows (MUST/SHOULD,
  owner, evidence). Every review and acceptance cites rows, so "done" is checkable, not a feeling.
- **Full spec in every handoff.** Seats never read "the room"; each handoff pastes the spec
  sections it covers. This kept the context of every seat small and self-contained.
- **Verifier never reads the code.** It writes acceptance cases from the spec in parallel with
  the build, then tests only the running container. It caught timing and volume failures that
  unit tests missed.
- **Parallel work behind interfaces.** The builder owns the service; the reviewer builds the
  decision component (the planner) behind an interface the lead fixes. Both proceed at once.
- **Pace and budget rules.** At most two review rounds per item; close a stage once every MUST
  row passes and the isolated check claims it; long evidence goes in committed files, not the room.
- **Model choice.** Sonnet for all Claude seats including the lead: the practice run with an Opus
  lead used most of a 5-hour subscription window on one stage. Gemini on the reviewer seat gives
  a second model family a say on every change.

## Measured cost and time (judged run)

- Delivery time: 23:42 → 01:54 CET (2 h 12 min) for stages 1 to 4.
- Claude Code seats (`usage.json`, 3 sessions, claude-sonnet-5-5): 538,691 output tokens,
  1,128 uncached input, 87.4 M cache-read and 1.19 M cache-write tokens. Run on a Claude Max
  subscription, no metered API spend.
- Reviewer (Antigravity, gemini-4-hydrogen): not covered by `harness usage`. Its context reached
  about 300 k tokens before its session was canceled during stage 3. It ran on a Google AI Pro
  subscription, no metered spend.
- Commits by seat: verifier 23, builder 9, lead 9, reviewer 4.

## How the factory catches a bad result

- Stage 1: the reviewer rejected two defects in the builder's core (a missing token team check
  and an import validation gap); the builder fixed both before acceptance.
- Stage 1 (practice run): the verifier measured the planner at 3.6 to 6.4 s at the maximum data
  volume, against a 1 s limit, and the lead rejected it with a CPU-time budget. A second finding
  showed an upgrade target that opened a worse advisory than it closed.
- Stage 3: 0 rule violations over 360 brute-force-checked graphs before acceptance.
- Every stage closed only after the verifier accepted every MUST row on one committed revision and
  the isolated harness claimed the stage (evidence paths in each ledger).

## What failed and what we changed

- **Seats running out of quota.** Our first toy run used Codex and a free OpenCode model; both hit
  usage limits mid-run and the run stalled after stage 3. We added the "when a seat is unavailable"
  rule (reassign after a limit or two silent reminders, keep separation of duties) and moved to
  subscription seats with headroom.
- **Reviewer crash in the judged run.** During stage 3 the Antigravity session ended with
  "context canceled" in the middle of the planner. The room went silent for 45 minutes until one
  human nudge pointed the lead at its own rule. The lead then reassigned the planner to the builder,
  the verifier checked it, and the substitution is recorded in `ledger/stage-3.md`. Next change: the
  lead re-checks silent seats on its own timer, so no human nudge is needed.
- **Over-polishing.** The Opus-led practice run spent over 5 hours on stage 1 chasing planner speed
  far past the limit. The pace and budget rules cut the judged run to 2 h 12 min for four stages.
- **Machine sleep and stale sessions.** The laptop slept during the practice run and old room
  sessions kept respawning. We now keep the machine awake during runs and close other rooms first.
- **Mention format.** Gemini sometimes wrote handles as plain text or sent empty messages; the
  mandates now require real mentions and no empty messages.

## Known limits

- At maximum volume, 50 concurrent `as_of` summary reads with 50 different values measured
  0.95 to 1.00 s on a loaded laptop, against the 1 s limit (recorded as a follow-up in `ledger/stage-4.md`).
- Stage 3's rule-4 completeness search is capped at 10,000 steps per plan.
- Inherited configuration: the Claude seats also load the account's global skills (a few personal
  and claude.ai-synced skills). They are not part of the mandates.
