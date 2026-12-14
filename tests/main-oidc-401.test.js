import { OIDC_ENV, test } from "./main.js";

// Verify OIDC 401 failures include the decoded JWT claims.
await test((mockPool) => {
  const payload = Buffer.from(JSON.stringify({
    sub: "repo:actions/create-github-app-token:ref:refs/heads/main",
    aud: "https://github.com/login/oauth",
    repository: "actions/create-github-app-token",
  })).toString("base64url");
  process.env.OIDC_TEST_TOKEN = `eyJhbGciOiJSUzI1NiJ9.${payload}.test-signature`;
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
