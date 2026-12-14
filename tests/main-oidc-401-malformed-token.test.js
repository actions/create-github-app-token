import { OIDC_ENV, test } from "./main.js";

// Verify malformed OIDC tokens preserve the original 401 without adding claims.
await test((mockPool) => {
  process.env.OIDC_TEST_TOKEN = "not-a-jwt";
  process.env.INPUT_OWNER = "smockle";
  delete process.env.INPUT_REPOSITORIES;

  mockPool
    .intercept({
      path: "/users/smockle/installation?client_id=Iv1.0123456789abcdef",
      method: "GET",
      headers: {
        accept: "application/vnd.github.v3+json",
        "user-agent": "actions/create-github-app-token",
      },
    })
    .reply(
      401,
      { message: "Unauthorized" },
      { headers: { "content-type": "application/json" } },
    );
}, OIDC_ENV);
