// A comma-separated list scopes the token to each repository after trimming whitespace.
import { DEFAULT_ENV, REPO_NAME, test } from "./main.js";

export default await test(import.meta, {
  env: {
    INPUT_OWNER: DEFAULT_ENV.GITHUB_REPOSITORY_OWNER,
    INPUT_REPOSITORIES: ` ${REPO_NAME}, toolkit  ,checkout`,
  },
});
