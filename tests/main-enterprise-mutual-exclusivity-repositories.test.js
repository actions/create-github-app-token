// Verify `main` exits with an error when `enterprise` is used with `repositories` input.
import { testInputs } from "./main.js";

export default await testInputs(import.meta, {
  expectedExitCode: 1,
  env: { INPUT_ENTERPRISE: "test-enterprise", INPUT_REPOSITORIES: "repo1,repo2" },
});
