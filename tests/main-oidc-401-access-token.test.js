// Verify OIDC 401 failures from installation access-token creation include JWT claims.
import { OIDC_JWT_ENV, test } from "./main.js";

export default await test(import.meta, {
  expectedExitCode: 1,
  env: OIDC_JWT_ENV,
  setup({ token }) {
    token.reply(401, { message: "Unauthorized" }, {
      headers: { "content-type": "application/json" },
    });
  },
});
