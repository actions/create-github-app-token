// A full repository name matching the owner scopes the token to that repository.
import { DEFAULT_ENV, test } from "./main.js";

export default await test(import.meta, {
  env: {
    INPUT_OWNER: DEFAULT_ENV.GITHUB_REPOSITORY_OWNER,
    INPUT_REPOSITORIES: DEFAULT_ENV.GITHUB_REPOSITORY,
  },
});

