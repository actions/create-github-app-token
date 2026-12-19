// Verify enterprise installation lookup retries when the GitHub API returns a 500 error.
import { mockInstallationError, test } from "./main.js";

export default await test(import.meta, {
  env: { INPUT_ENTERPRISE: "test-enterprise" },
  setup: mockInstallationError(500),
});
