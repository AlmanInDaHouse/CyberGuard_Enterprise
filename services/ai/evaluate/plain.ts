/**
 * The attacks' events as they are, without the filter (SPEC-039 Amendment 2026-12-29, point 7): the
 * fields of SPEC-038 §Data contracts §2 in their order, with the values in clear. What this makes says
 * what the filter costs. It takes the rows of an invented form and nothing else: no recorded hour has a
 * way here.
 */
import { EVENT_CLASSES, type EventClass } from "../src/filter/index.js";
import { WORDS } from "../src/words/index.js";
import { decodedIn } from "./decoded.js";
import type { Form } from "./forms.js";
import type { FormRows, Row } from "./rows.js";

const ACTIVITY: Record<EventClass, string> = { process: "launch", network: "open", logon: "logon" };

export interface PlainText {
  class: EventClass;
  text: string;
}

/** The text of each event of a form, in their order. */
export function plainTexts(form: Form, rows: FormRows): PlainText[] {
  return rows.events.map((row, i) => {
    const eventClass = EVENT_CLASSES[row.class_uid as keyof typeof EVENT_CLASSES];
    const image = rows.images[i] ?? "unknown";
    const fields: [string, unknown][] = [
      ["class", eventClass],
      ["activity", ACTIVITY[eventClass]],
      ["seen", "never"],
      ["part_of_day", form.when],
      ["computer", rows.computer],
    ];
    if (eventClass === "process") {
      fields.push(
        ["user", row.process_user_uid],
        ["image", row.image_file_name],
        ["parent_image", image],
        ["command_line", row.process_command_line],
        ...decodedIn(String(row.process_command_line), String(row.image_file_name)).map(
          (script): [string, unknown] => ["decoded", script],
        ),
      );
    } else if (eventClass === "network") {
      fields.push(
        ["image", image],
        ["direction", row.net_direction],
        ["protocol", row.net_protocol],
        ["source", row.src_ip],
        ["source_port", row.src_port],
        ["destination", row.dst_ip],
        ["destination_port", row.dst_port],
      );
    } else {
      const type = `${row.logon_type_id} `;
      fields.push(
        ["source", row.src_ip],
        ["logon_type", WORDS.schema.logon_type.find((x) => x.startsWith(type)) ?? "other"],
        ["outcome", row.status_id === 1 ? "success" : "failure"],
        ["status", row.status_code],
        ["sub_status", row.status_detail],
        ["auth", row.auth_protocol],
        ["workstation", row.src_hostname],
        ["account", row.user_name],
        ["account_id", row.user_uid],
      );
    }
    const text = fields
      .filter(([, value]) => value !== "")
      // A line break in a value would begin a field: the filter writes the same word for it.
      .map(([name, value]) => `${name}: ${String(value).replace(/\r?\n/g, "<newline>")}`)
      .join("\n");
    return { class: eventClass, text };
  });
}
