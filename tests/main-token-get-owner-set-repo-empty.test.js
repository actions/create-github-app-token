// Blank entries and separators alone still select the owner's installation.
import { test } from "./main.js";

export default await test(import.meta, {
  env: { INPUT_OWNER: " actions ", INPUT_REPOSITORIES: " ,\n, " },
});
