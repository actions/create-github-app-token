import { OIDC_JWT_ENV, test } from "./main.js";

// Verify OIDC 401 failures from installation access-token creation include JWT claims.
await test((mockPool) => {
  mockPool
    .intercept({
      path: `/app/installations/123456/access_tokens?client_id=${OIDC_JWT_ENV["INPUT_CLIENT-ID"]}`,
      method: "POST",
      headers: {
        accept: "application/vnd.github.v3+json",
        "user-agent": "actions/create-github-app-token",
        authorization: `Bearer ${OIDC_JWT_ENV.OIDC_TEST_TOKEN}`,
      },
    })
    .reply(
      401,
      { message: "Unauthorized" },
      { headers: { "content-type": "application/json" } },
    );
}, OIDC_JWT_ENV);
