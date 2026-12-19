// A repository installation lookup succeeds after retrying an HTTP 500 response.
import { mockInstallationError, test } from "./main.js";

export default await test(import.meta, {
  env: { INPUT_OWNER: "actions", INPUT_REPOSITORIES: "failed-repo" },
  setup: mockInstallationError(500),
});
