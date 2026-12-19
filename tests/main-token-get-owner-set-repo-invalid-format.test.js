// Verify `main` exits with an error when a repository entry is neither a repository name nor an owner/repository name.
import { DEFAULT_ENV, testInputs } from "./main.js";

export default await testInputs(import.meta, {
  expectedExitCode: 1,
  env: {
    INPUT_OWNER: DEFAULT_ENV.GITHUB_REPOSITORY_OWNER,
    INPUT_REPOSITORIES: "octocat/hello-world/extra",
  },
});
