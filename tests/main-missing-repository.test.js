// Verify `main` exits with an error when `GITHUB_REPOSITORY` is missing.
import { testInputs } from "./main.js";

export default await testInputs(import.meta, {
  expectedExitCode: 1,
  env: { GITHUB_REPOSITORY: undefined },
});
