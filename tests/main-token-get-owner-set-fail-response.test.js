// An owner installation lookup succeeds after retrying an HTTP 500 response.
import { mockInstallationError, test } from "./main.js";

export default await test(import.meta, {
  env: { INPUT_OWNER: "smockle" },
  setup: mockInstallationError(500),
});
