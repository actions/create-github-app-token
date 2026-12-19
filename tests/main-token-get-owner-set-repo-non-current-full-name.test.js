// The action looks up the first listed repository and strips owner prefixes from the token request.
import { DEFAULT_ENV, test } from "./main.js";

export default await test(import.meta, {
  env: {
    INPUT_OWNER: DEFAULT_ENV.GITHUB_REPOSITORY_OWNER,
    INPUT_REPOSITORIES: `${DEFAULT_ENV.GITHUB_REPOSITORY_OWNER}/toolkit,checkout`,
  },
});

