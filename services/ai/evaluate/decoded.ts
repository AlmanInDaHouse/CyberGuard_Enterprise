/** The scripts that PowerShell would decode from a line and run, as the filter finds them. */
import { ownNames } from "../src/filter/own-names.js";
import { readLine } from "../src/filter/read.js";
import { EventState } from "../src/filter/state.js";

export function decodedIn(line: string, image: string): string[] {
  const event = { class_uid: 1007, activity_id: 1, image_file_name: image };
  try {
    return readLine(new EventState(ownNames(event)), line, { decode: true, image }).e.decoded;
  } catch {
    // The filter refuses the line whole, and nothing of it leaves.
    return [];
  }
}
