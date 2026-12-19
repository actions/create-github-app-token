// An explicit owner and one repository name limit the token to that repository.
import { DEFAULT_ENV, REPO_NAME, test } from "./main.js";

export default await test(import.meta, {
  env: {
    INPUT_OWNER: DEFAULT_ENV.GITHUB_REPOSITORY_OWNER,
    INPUT_REPOSITORIES: REPO_NAME,
  },
});
