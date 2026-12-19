// Installation lookup and token creation both use the custom GitHub API URL.
import { DEFAULT_ENV, REPO_NAME, test } from "./main.js";

export default await test(import.meta, {
  env: {
    INPUT_OWNER: DEFAULT_ENV.GITHUB_REPOSITORY_OWNER,
    INPUT_REPOSITORIES: REPO_NAME,
    "INPUT_GITHUB-API-URL": "https://github.acme-inc.com/api/v3",
  },
});
