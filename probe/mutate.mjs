// Probe only: named defects, each at exactly one place.
import { readFileSync, writeFileSync } from "node:fs";
const S = "agent/cg-setup/src/";
const DEFECTS = {
  "key-not-passed": [["deploy/windows/bundle/Bundle.wxs", ' --command-key=&quot;[CG_COMMAND_KEY]&quot;', ""]],
  "never-lifts": [[S + "verbs.rs", "    step.uninstallation\n        && installed", "    false && step.uninstallation\n        && installed"]],
  "always-lifts": [[S + "verbs.rs", "    step.uninstallation\n        && installed", "    true || step.uninstallation\n        && installed"]],
  "lifts-nothing": [[S + "verbs.rs", "wfp::remove()", "wfp::read().map(drop)"]],
  "lifts-on-every-run": [[S + "verbs.rs", "    if step.uninstallation && lifts_isolation(step, installed().as_ref()) {", "    let _ = (&installed, lifts_isolation);\n    if true {"]],
  "key-lost-without-one": [[S + "verbs.rs", "let command_key = typed.or(given);", "let command_key = typed.or(given).or(cg_agent::service::command_key::CommandKey::parse(\"none\"));"]],
  "key-lost": [
    [S + "verbs.rs", "let command_key = typed.or(given);", 'let command_key = typed.or(given).or(cg_agent::service::command_key::CommandKey::parse("none"));'],
    [S + "preflight.rs", '        inputs::command_key(self.command_key.as_deref().unwrap_or(""))\n            .map_err(|reason| Refusal::new(INVALID_INPUT, format!("invalid input: {reason}")))', '        Ok(inputs::command_key(self.command_key.as_deref().unwrap_or("")).unwrap_or(None))'],
    [S + "dialog.rs", "command_key: typed_command_key(dialog)?,", "command_key: typed_command_key(dialog).map(|_| String::new())?,"],
  ],
};
for (const name of process.argv.slice(2)) {
  for (const [file, from, to] of DEFECTS[name]) {
    const text = readFileSync(file, "utf8").replaceAll("\r\n", "\n");
    if (text.split(from).length !== 2) throw new Error(`${name}: ${file}: ${text.split(from).length - 1}`);
    writeFileSync(file, text.replace(from, () => to));
  }
  console.log("defect", name);
}
