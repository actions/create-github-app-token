// OIDC uses the GitHub.com audience by default and preserves the requested token permissions.
import { OIDC_ENV, test } from "./main.js";

export default await test(import.meta, {
  env: {
    ...OIDC_ENV,
    GITHUB_SERVER_URL: undefined,
    "INPUT_PERMISSION-ISSUES": "write",
  },
});
