// Verify four failed token requests produce three retry notices and one final error.
import { OIDC_OWNER_ENV, test } from "./main.js";

export default await test(import.meta, {
  expectedExitCode: 1,
  env: OIDC_OWNER_ENV,
  setup: ({ installation, token }) => {
    installation.reply(200, { id: "123456", app_slug: "github-actions" }, {
      headers: { "content-type": "application/json" },
    }).times(3);
    token.reply(500, "GitHub API not available").times(4);
  },
});
