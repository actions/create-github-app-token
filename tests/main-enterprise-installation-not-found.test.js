// A 404 during installation lookup tells the user which enterprise slug had no match.
import { mockInstallationError, test } from "./main.js";

export default await test(import.meta, {
  expectedExitCode: 1,
  env: { INPUT_ENTERPRISE: "test-enterprise" },
  setup: mockInstallationError(404),
});
