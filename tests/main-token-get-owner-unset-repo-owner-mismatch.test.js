// Verify `main` exits with an error when a full repository name does not match the default owner.
import { testInputs } from "./main.js";

export default await testInputs(import.meta, {
  expectedExitCode: 1,
  env: { INPUT_REPOSITORIES: "octocat/hello-world" },
});
