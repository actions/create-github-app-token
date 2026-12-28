// Verify that a transient OIDC token request failure is followed by a success notice.
import { OIDC_OWNER_ENV, test } from "./main.js";

export default await test(import.meta, {
  env: OIDC_OWNER_ENV,
  setup: ({ installation, token }) => {
    installation.reply(200, { id: "123456", app_slug: "github-actions" }, {
      headers: { "content-type": "application/json" },
    });
    token.reply(500, "GitHub API not available");
  },
});
