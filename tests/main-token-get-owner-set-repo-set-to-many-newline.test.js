// A newline-separated list scopes the token to each repository, ignoring blank lines and spaces.
import { DEFAULT_ENV, REPO_NAME, test } from "./main.js";

export default await test(import.meta, {
  env: {
    INPUT_OWNER: DEFAULT_ENV.GITHUB_REPOSITORY_OWNER,
    INPUT_REPOSITORIES: `\n ${REPO_NAME}\ntoolkit \n\n checkout \n`,
  },
});
