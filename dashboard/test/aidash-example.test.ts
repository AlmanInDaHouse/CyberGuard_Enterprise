// @vitest-environment node
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, test } from "vitest";
import { EXAMPLE, figureLines } from "../src/lib/api/ai";
import { FIGURES } from "./helpers/ai";

// aidash_example — SPEC-039 §Operational §6: the form that turns the triage on shows one invented
// event with the text that would leave for it. The text is what SPEC-038's filter writes for that
// event, and not what somebody remembers of it: here the filter of services/ai writes it again. Its
// module is loaded by its place, since production code is not shared between services.
//
// aidash_figures — §Operational §13: the page puts the evaluation's figures in words. They are the
// counts of the record that services/ai reads, no more and no fewer: with another form of it, the
// words are to be written again.

const FILTER = fileURLToPath(new URL("../../services/ai/src/filter/index.ts", import.meta.url));
const RECORD = fileURLToPath(
  new URL("../../services/ai/src/evaluation/record.ts", import.meta.url),
);

interface RecordForm {
  evaluationRecordSchema: { parse(record: unknown): { figures: unknown } };
}

interface Filter {
  filterEvent(
    event: Record<string, unknown>,
    facts: { seen: string; part_of_day: string },
  ): { sent: true; text: string; map: { original: string }[] } | { sent: false; reason: string };
}

/** The event that the form's words describe, as the reader would have it. */
const USER = "ana.example";
const COMPUTER = "LAPTOP-EXAMPLE";
const OPENED = `C:\\Users\\${USER}\\Documents\\holiday-plan.txt`;
const EVENT = {
  class_uid: 1007,
  activity_id: 1,
  computer: COMPUTER,
  process_name: "notepad.exe",
  image_file_name: "C:\\Windows\\System32\\notepad.exe",
  parent_image: "C:\\Windows\\explorer.exe",
  process_command_line: `notepad.exe ${OPENED}`,
  process_user_uid: "S-1-5-21-1111111111-2222222222-3333333333-1001",
  process_cmd_line_redacted: false,
  process_cmd_line_possibly_truncated: false,
  process_kernel_record_unavailable: false,
};

describe("aidash_example — the form's invented example", () => {
  test("aidash_example: its text is what the filter writes for its event, and holds nothing of the event's names", async () => {
    for (const said of [USER, COMPUTER, OPENED]) expect(EXAMPLE.event).toContain(said);
    const filter = (await import(pathToFileURL(FILTER).href)) as Filter;
    const left = filter.filterEvent(EVENT, { seen: "few", part_of_day: "working-hours" });
    expect(left).toMatchObject({ sent: true, text: EXAMPLE.text });
    for (const name of ["ana", "LAPTOP", "holiday", "1111111111"]) {
      expect(EXAMPLE.text).not.toContain(name);
    }
  });
});

describe("aidash_figures — the evaluation's figures in words", () => {
  test("aidash_figures: they are the counts of the record that services/ai takes, and each is said", async () => {
    const { evaluationRecordSchema } = (await import(pathToFileURL(RECORD).href)) as RecordForm;
    const record = {
      function: "triage",
      date: "2027-01-15",
      model: "clef-flash-1",
      question_set_digest: "a".repeat(64),
      code_digest: "b".repeat(64),
      figures: FIGURES,
    };
    expect(evaluationRecordSchema.parse(record).figures).toEqual(FIGURES);

    const said = figureLines(FIGURES);
    expect(said).toHaveLength(4);
    for (const [part, counts] of Object.entries(FIGURES)) {
      for (const [name, n] of Object.entries(counts)) {
        const other = figureLines({ ...FIGURES, [part]: { ...counts, [name]: n + 1 } });
        expect(other.map(([title]) => title)).toEqual(said.map(([title]) => title));
        expect(other, `${part}.${name}`).not.toEqual(said);
      }
    }
  });

  test("aidash_figures: what fell to low is a part of what could be sent with its text, as the bar counts it", () => {
    const deceived = { marked_without: 40, fell_to_low: 3, not_sent: 10 };
    const [, value] = figureLines({ ...FIGURES, deceived }).at(-1) ?? [];
    expect(value).toBe("3 of 30 (10%). Could not be sent with that text: 10.");
  });
});
