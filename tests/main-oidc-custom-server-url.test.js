// Verify the OIDC audience is derived from `GITHUB_SERVER_URL`, using an `owner` target.
import { DEFAULT_ENV, OIDC_ENV, test } from "./main.js";

export default await test(import.meta, {
  env: {
    ...OIDC_ENV,
    GITHUB_SERVER_URL: "https://github.example.com",
    INPUT_OWNER: DEFAULT_ENV.GITHUB_REPOSITORY_OWNER,
    INPUT_REPOSITORIES: undefined,
  },
});
