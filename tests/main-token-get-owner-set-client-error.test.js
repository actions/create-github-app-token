// A 403 during owner installation lookup fails the step without a retry.
import { mockInstallationError, test } from "./main.js";

export default await test(import.meta, {
  expectedExitCode: 1,
  env: { INPUT_OWNER: "smockle" },
  setup: mockInstallationError(403),
});
