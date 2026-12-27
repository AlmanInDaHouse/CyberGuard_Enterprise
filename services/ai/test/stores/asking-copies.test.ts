import { randomUUID } from "node:crypto";
import { afterEach, beforeEach, describe, expect, inject, it } from "vitest";
import type { MapEntry } from "../../src/filter/index.js";
import { answerCopies, withNames } from "../../src/reader/copies.js";
import { SenderSilentError } from "../../src/reader/sender-link.js";
import { AskKit, answer, word } from "./asking-kit.js";
import { DAY, HOUR, RECIPIENT, SECOND, newOrg } from "./reader-kit.js";

// SPEC-039 §Operational §10 and §Data contracts §5: the reader's part of triage_ac_014.

let ask: AskKit;
let org: string;
beforeEach(async () => {
  ask = await AskKit.start(inject("stores"));
  org = newOrg();
  await ask.kit.switch(org, ask.kit.clock - HOUR);
  await ask.look();
});
afterEach(async () => {
  await ask?.stop();
});

/** Where the texts of these tests go. */
const PLACE = { address: RECIPIENT.address, model: RECIPIENT.model };
const TEXT = "user: <user-1>\nimage: <name-1>\\<name-2>\ncomputer: <host-1>";
const entry = (field: string, placeholder: string, original: string): MapEntry => ({
  field,
  placeholder,
  original,
});
const MAP = [
  entry("user", "<user-1>", "a <name-1> person"),
  entry("image", "<name-1>", "folder $&"),
  entry("image", "<name-2>", "tool.exe"),
  entry("computer", "<host-1>", "PC-1"),
];

const request = async (of: string, agent: string, event: string, ago = 0): Promise<string> => {
  const { rows } = await ask.kit.super.query<{ request_id: string }>(
    `INSERT INTO ai.copy_requests (org_id, user_id, agent_id, event_id, created_at)
     VALUES ($1, gen_random_uuid(), $2, $3, $4) RETURNING request_id`,
    [of, agent, event, new Date(ask.kit.clock - ago)],
  );
  return rows[0]?.request_id ?? "";
};
const copy = async (id: string) =>
  (await ask.kit.super.query("SELECT * FROM ai.copies WHERE request_id = $1", [id])).rows[0];
/** An agent and an event whose text was sent. */
const sent = async (map = MAP): Promise<[string, string]> => {
  const [agent, event] = [randomUUID(), randomUUID()];
  await ask.wait(org, TEXT, { agent, event, map });
  await ask.askAll();
  return [agent, event];
};

describe("triage_ac_014 (the copy)", () => {
  it("triage_ac_014 (the names back): each placeholder in the map's order, and no original read again", () => {
    expect(withNames(TEXT, MAP)).toBe(
      "user: a <name-1> person\nimage: folder $&\\tool.exe\ncomputer: PC-1",
    );
    expect(withNames("nothing", [])).toBe("nothing");
    expect(() => withNames("no such", MAP)).toThrow();
  });

  it("triage_ac_014 (a request): the text, the same with the names, the computer and time of the event it was made from, and where, with which model and when it went", async () => {
    const [agent, event] = await sent();
    // It went two minutes before anyone asked.
    ask.kit.clock += 120 * SECOND;
    await ask.kit.super.query(
      `INSERT INTO ingest.agents (agent_id, org_id, hostname, pubkey, cert_pem, expires_at)
       VALUES ($1, $2, 'PC-1', '', '', now())`,
      [agent, org],
    );
    // Another computer's event of the same act.
    const [other, itsEvent] = [randomUUID(), randomUUID()];
    await ask.pool.query(
      `INSERT INTO ai.event_marks (org_id, agent_id, event_id, class_uid, arrived_at, text_id)
       SELECT org_id, $2, $3, class_uid, now(), text_id FROM ai.event_marks WHERE event_id = $1`,
      [event, other, itsEvent],
    );
    const id = await request(org, other, itsEvent);
    expect(await answerCopies(ask.pool, ask.now)).toEqual({ given: 1, noText: 0, tooMany: 0 });
    const text = Object.values(await ask.texts(org))[0];
    expect(await copy(id)).toMatchObject({
      org_id: org,
      text: TEXT,
      named_text: withNames(TEXT, MAP),
      agent_id: agent,
      event_id: event,
      computer: "PC-1",
      event_time: text?.arrived_at,
      address: RECIPIENT.address,
      model: RECIPIENT.model,
      sent_at: new Date(ask.kit.clock - 120 * SECOND),
      reason: null,
      created_at: ask.now(),
      kept_until: new Date(ask.kit.clock + HOUR),
    });
    expect(await answerCopies(ask.pool, ask.now)).toEqual({ given: 0, noText: 0, tooMany: 0 });
  });

  it("triage_ac_014 (no text): an event with no mark, a reason, a text not sent, one past its end or another org's says so", async () => {
    const agent = randomUUID();
    const [noMark, reason, notSent, past] = [1, 2, 3, 4].map(() => randomUUID()) as [
      string,
      string,
      string,
      string,
    ];
    await ask.pool.query(
      `INSERT INTO ai.event_marks (org_id, agent_id, event_id, class_uid, arrived_at, reason)
       VALUES ($1, $2, $3, 1007, now(), 'cut')`,
      [org, agent, reason],
    );
    await ask.wait(org, "not sent", { agent, event: notSent });
    await ask.wait(org, "past its end", {
      agent,
      event: past,
      arrived: ask.kit.clock - 31 * DAY,
    });
    await ask.pool.query("UPDATE ai.texts SET sent_at = now() WHERE text = 'past its end'");
    const ids = [];
    for (const event of [noMark, reason, notSent, past]) ids.push(await request(org, agent, event));
    await answerCopies(ask.pool, ask.now);
    const [mine, itsEvent] = await sent();
    ids.push(await request(newOrg(), mine, itsEvent));
    await answerCopies(ask.pool, ask.now);
    for (const id of ids) {
      expect(await copy(id)).toMatchObject({
        reason: "no_text",
        text: null,
        named_text: null,
        address: null,
        sent_at: null,
      });
    }
  });

  it("triage_ac_014 (a sender that is down): a text that never left has no copy, and one that the sender took before it died has", async () => {
    const goes = async (left: boolean) => {
      const [agent, event] = [randomUUID(), randomUUID()];
      const id = await ask.wait(org, TEXT, { agent, event, map: MAP });
      ask.sender.reply = () => {
        throw new SenderSilentError(left ? "ECONNRESET" : "ECONNREFUSED", left);
      };
      await ask.askAll();
      await ask.look();
      const asked = await request(org, agent, event);
      await answerCopies(ask.pool, ask.now);
      const { rows } = await ask.kit.super.query(
        "SELECT state, sent_at, address, model FROM ai.texts WHERE text_id = $1",
        [id],
      );
      return {
        id,
        text: rows[0],
        copy: await copy(asked),
        again: () => request(org, agent, event),
      };
    };
    const never = await goes(false);
    expect(never.text).toEqual({ state: "waiting", sent_at: null, address: null, model: null });
    expect(never.copy).toMatchObject({ reason: "no_text", text: null, sent_at: null });
    await ask.pool.query(
      "UPDATE ai.texts SET state = 'not_rated', reason = 'no_room', ended_at = now(), in_use = false WHERE text_id = $1",
      [never.id],
    );

    const taken = await goes(true);
    expect(taken.text).toMatchObject({ state: "waiting", sent_at: ask.now(), ...PLACE });
    expect(taken.copy).toMatchObject({ reason: null, text: TEXT, sent_at: ask.now(), ...PLACE });

    // One that had gone once, and then met no sender: it was sent, the first time.
    const first = ask.now();
    ask.kit.clock += HOUR / 60;
    ask.sender.reply = () => {
      throw new SenderSilentError("ECONNREFUSED", false);
    };
    await ask.askAll();
    await ask.look();
    const id = await taken.again();
    await answerCopies(ask.pool, ask.now);
    expect(await copy(id)).toMatchObject({ reason: null, sent_at: first, ...PLACE });

    // And it is asked once the sender is back.
    ask.sender.reply = () => answer(0.8);
    await ask.askAll();
    expect((await ask.texts(org))[TEXT]).toMatchObject({ state: "rated", sent_at: ask.now() });
  });

  it("triage_ac_014 (a vendor that does not answer): its text may have left, and the copy says it", async () => {
    const [agent, event] = [randomUUID(), randomUUID()];
    await ask.wait(org, TEXT, { agent, event, map: MAP });
    ask.sender.reply = () => word("unavailable");
    await ask.askAll();
    const id = await request(org, agent, event);
    await answerCopies(ask.pool, ask.now);
    expect(await copy(id)).toMatchObject({
      reason: null,
      text: TEXT,
      sent_at: ask.now(),
      ...PLACE,
    });
  });

  it("triage_ac_014 (a copy that cannot be made): it holds up no other, and is tried again", async () => {
    // A map that is not its text's.
    const [agent, event] = await sent([entry("user", "<user-9>", "nobody")]);
    const bad = await request(org, agent, event, 60_000);
    const [other, itsEvent] = await sent();
    const good = await request(org, other, itsEvent);
    await expect(answerCopies(ask.pool, ask.now)).rejects.toThrow("the map is not the text's");
    expect(await copy(good)).toMatchObject({ text: TEXT, reason: null });
    expect(await copy(bad)).toBeUndefined();
    await expect(answerCopies(ask.pool, ask.now)).rejects.toThrow("the map is not the text's");
  });

  it("triage_ac_014 (the 31st of an hour): it is refused, another org's is not, and an hour later it is given", async () => {
    // The clock moves on, and no copy may say it is made in the future.
    ask.kit.clock -= 2 * HOUR;
    await ask.kit.switch(org, ask.kit.clock - HOUR);
    await ask.look();
    const [agent, event] = await sent();
    const ids = [];
    for (let i = 0; i < 31; i += 1) ids.push(await request(org, agent, event, 31_000 - i * 1000));
    // Those that gave nothing do not count.
    await request(org, agent, randomUUID(), 40_000);
    expect(await answerCopies(ask.pool, ask.now)).toEqual({ given: 30, noText: 1, tooMany: 1 });
    // Its agent never said the computer's name.
    expect(await copy(ids[29] as string)).toMatchObject({ reason: null, computer: null });
    expect(await copy(ids[30] as string)).toMatchObject({ reason: "too_many", named_text: null });
    const other = newOrg();
    await request(other, agent, event);
    expect((await answerCopies(ask.pool, ask.now)).noText).toBe(1);
    ask.kit.clock += HOUR;
    await request(org, agent, event);
    expect((await answerCopies(ask.pool, ask.now)).given).toBe(1);
  });

  it("triage_ac_014 (a request of more than an hour ago): nobody waits for it, and no copy is made", async () => {
    const [agent, event] = await sent();
    const id = await request(org, agent, event, HOUR + 1000);
    await request(org, agent, event, HOUR - 1000);
    expect(await answerCopies(ask.pool, ask.now)).toEqual({ given: 1, noText: 0, tooMany: 0 });
    expect(await copy(id)).toBeUndefined();
  });
});
