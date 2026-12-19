// Verify `main` exits with an error when `enterprise` is used with `owner` input.
import { testInputs } from "./main.js";

export default await testInputs(import.meta, {
  expectedExitCode: 1,
  env: { INPUT_ENTERPRISE: "test-enterprise", INPUT_OWNER: "test-owner" },
});
