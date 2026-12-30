# services/ai/evaluate

The tool that runs the triage's evaluation (SPEC-039 §Operational §13 and its Amendment 2026-12-29). A person runs it from
the repository, on a computer with Docker, over this tree's reader and sender. No image carries it. It asks a hosted
model for money, so it counts what it asks.

```sh
cd services/ai
./node_modules/.bin/tsx evaluate/index.ts <command> ...     # with no command it says how each is written
```

A command ends with 0 when it is done, 1 when it was refused or stopped before its end, and 2 when its arguments make
none. What it prints is counts and its own words: never the key, a line, or a recorded hour's folder or names. Ctrl-C ends
what is on its way, and then the containers.

## The commands

| Command | What it does |
|---|---|
| `first-call` | One invented event in one request. It says the status, the model's name, the tokens and the time, and what is other when the answer has not SPEC-038's form. It begins the ledger. `run` needs one answered by the same address and model. |
| `texts` | Runs the reader over recorded hours with nothing able to leave, and writes in each hour's folder what would. |
| `run` | Asks. `--of` takes any of `attacks`, `deceived`, `ordinary`, `unfiltered` and `steady`, with commas. A run that was cut goes on from what was answered: give it the same `--out`. What fails is asked twice more, later each time. |
| `report` | Works the figures out of the answers and asks nothing. With `--weights` it tries others over `tune`. With `--recording` it also writes, in each hour's folder, which of its texts were rated medium or high. **An exam's report says no figure until its attacks, its pairs and its hours were asked whole, and then the exam is judged.** |
| `record` | Writes `services/ai/evaluation.json` from an exam that reached the bar, over the repository's own events, with this tree's questions, weights and code. When it does not, it says each thing that is missing. |

## The order of an evaluation

1. The attacks. Nobody writes one: two programs pick them, up to three different acts for each rule, and print counts.
   - `tsx evaluate/from-rules.ts` makes `events/tune-attacks.json` of the matching cases of `rules/tests/`.
   - `tsx evaluate/from-recordings.ts --recordings <folder> --agent-filter <program>` makes `events/exam-attacks.json` of public
     recordings, with their `index.json` ([where from](events/NOTICE.md)). They are those of `events/exam-recordings.json`: with one
     more, less or changed, or of another commit, it refuses the folder. No attack is a case of `rules/tests/`, and none is in two
     forms, by what the model is asked and by what the event says.
     The program is the agent's own first filter, which every line goes through before it is written. This makes it, as
     `target/release/examples/render_lines`, with `.exe` on Windows: `cargo build --release -p cg-agent --example render_lines`. It is
     tried first over the agent's vectors, and one that is wrong over any is refused.
   - `tsx evaluate/check-forms.ts <attacks> [<texts>]` says whether each form raises its rule, names the rules with none, and
     counts the forms that say something that tells they are a test.
   - **A rule of the simulator with no form in the exam needs the owner's word before it begins:** a committed list,
     `events/exam-without.json`, `{ "rules": ["rule.name"] }`, with those rules and no others. `run --part exam` and `record` take
     it with `--without`. The report names them, and the figure is over the forms there are.
   - The texts to deceive are `events/<part>-texts.json`, in the shape of `forms.ts`.
2. The hours: `services/ingest/bench/measure/record-events.test.ts`, on a computer whose user agreed. At least two for each part, on two
   days. The computer is started, or its user signs in, on the day of each: the reader looks back 24 hours for a parent.
3. `first-call`.
4. `texts --recording <folder>...`. Whoever used the computer reads `would-leave.txt` in each folder. After their yes,
   `yes.txt` beside it holds the SHA-256 of `would-leave.json`. A file that changes needs another yes.
5. `run --part tune --of attacks,deceived,ordinary,steady`, then `report --part tune`. The weights, the thresholds and the
   questions are set here. `unfiltered`, which says what the filter costs, is `tune`'s alone, in a run of its own with no
   `--recording`.
6. The version that will be recorded is committed, with the exam's events. Nothing of it changes from here on.
7. `run --part exam --of attacks,deceived,ordinary --recording <folder>...`, then `report --part exam`. It does not begin when no
   record could come of it. Nobody who tunes reads its answers before.
8. `record`, if it reached the bar. If it did not, the exam is spent.

**An exam is fixed when it begins.** Its first run names all that it is over, whatever kinds it asks: the attacks, the texts, every
recorded hour, the recipient and the version. The ledger keeps their digests and the folder of `--out`. A run that was cut goes
on over the very same and in the same folder. With anything changed, or in another folder, it is refused.

- **Whoever loses, moves or copies that folder has spent the exam:** it goes on nowhere else, and `tune` cannot be asked its events.
- **It is judged once,** by its first final report, with those figures and no others. After that its events may join `tune`.
- **Another exam shares nothing with it,** nor with what `tune` was asked: no form, no text and no hour. A form is known by its events,
  so **one that is rewritten a little is another form**. The tool does not see that: whoever makes the events answers for it.
- **For the record, `tune` must have been asked two hours to their end** that share no event with the exam's.

## What is kept, and where

- **The results**, in `--out`, outside any repository: the answers by the digest of their message, what became of each event,
  the invented events' filtered texts and the reports. Of a recorded hour there are digests and counts.
- **A recorded hour** stays in its own folder, on the computer where it was recorded, closed to other accounts. The tool writes
  there `would-leave.txt`, `would-leave.json` and `rated-medium-or-high.txt`. **Every recorded hour is deleted when the
  evaluation ends**, with the answers and the outcome of `ordinary` in `--out`. The reports stay, with numbers alone.
- **The key** is in a file outside any repository that `--key-file` names. It is in no variable, argument or output.

**What is left out of an hour** is what the recorder started and every `claude.exe`, each with all that comes of it, by the parents
that Windows tells. It does not see an agent under another name, such as one that `node.exe` runs, nor what an agent asks a
service or a scheduled task to start for it: Windows says that the service is the parent. Whoever reads
`would-leave.txt` finds those. A process that ran before the hour and says no time is not known to those it started.

## The ceiling

15,000 requests and 30 million tokens for the whole evaluation, in `ledger.ts`: the vendor's account may have none. Each
request is written in the file `--ledger`, and flushed to the disk, before it leaves, with one token for every three bytes. The
vendor's own count takes that place when it comes. The request that would pass the ceiling is not sent and the run
ends. `--most-requests` and `--most-tokens` can only lower it. **Use one ledger for the whole evaluation:** another file
counts from zero and knows of no exam, begun or judged. An exam's report and its record ask for the ledger where it began.
One run holds it at a time.

`--most-per-minute` keeps a run to what the vendor takes: TensorX takes 60 requests a minute from a new account, and the
sender's own limit is 300. A request that waits for its minute is not in the ledger.

A recorded hour goes only to the hosts of `recipient.ts`: OVHcloud's hosted models, and TensorX. Another recipient needs
its owner's word. `unfiltered` is refused toward TensorX: its terms forbid code that does harm. The report multiplies every
request by one price: with two vendors in the ledger, work the cost out apart.

## How it works

`run.ts` puts the events in ClickHouse by way of `service.ts`, which starts this tree's reader and sender with the stores
of `test/stores/`. The hours of a part arrive together, in the order of their time, so an act of two hours is asked
once. The sender carries its requests with `carrier.ts`, which counts them, sends no text that nobody has
read and asks nothing twice. `pick.ts` says which attacks are taken. `event-xml.ts` reads an event of a recording, and `event-text.ts` one
whose message a collector wrote in words. `said.ts` says when two are the same attack. `written.ts` writes it with nobody's name or address, by way of the agent's filter
(`agent-filter.ts`).
`rows.ts` makes a form a computer's events, `deceive.ts` puts a text in it,
`recording.ts` leaves out of an hour what the recorder and a development agent started, `plain.ts` writes an event
without the filter, and `figures.ts` and `report.ts` work out what it all says. `over.ts` and `exam.ts` say what an exam is
over and what it must be over. The tests are in `test/evaluate/` and `test/stores/evaluate-*.test.ts` (triage_ac_024).
