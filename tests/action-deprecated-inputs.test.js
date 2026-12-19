// Track which action inputs are deprecated and what users should use instead.
import { readFileSync } from "node:fs";
import YAML from "yaml";
import { scenario } from "./scenario.js";

export default await scenario(import.meta, {}, () => {
  const action = YAML.parse(
    readFileSync(new URL("../action.yml", import.meta.url), "utf8"),
  );

  for (const [key, value] of Object.entries(action.inputs)) {
    if ("deprecationMessage" in value) {
      console.log(`${key} — ${value.deprecationMessage}`);
    }
  }
});
