// Base for all `main` tests.
// @ts-check
import { createMockAgent } from "./mock-agent.js";
import { scenario } from "./scenario.js";

export const DEFAULT_ENV = {
  GITHUB_REPOSITORY_OWNER: "actions",
  GITHUB_REPOSITORY: "actions/create-github-app-token",
  INPUT_ENTERPRISE: undefined,
  INPUT_OWNER: undefined,
  INPUT_REPOSITORIES: undefined,
  // inputs are set as environment variables with the prefix INPUT_
  // https://docs.github.com/actions/creating-actions/metadata-syntax-for-github-actions#example-specifying-inputs
  "INPUT_GITHUB-API-URL": "https://api.github.com",
  "INPUT_SKIP-TOKEN-REVOKE": "false",
  "INPUT_CLIENT-ID": "Iv1.0123456789abcdef",
  // This key is invalidated. It’s from https://github.com/octokit/auth-app.js/issues/465#issuecomment-1564998327.
  "INPUT_PRIVATE-KEY": `-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA280nfuUM9w00Ib9E2rvZJ6Qu3Ua3IqR34ZlK53vn/Iobn2EL
Z9puc5Q/nFBU15NKwHyQNb+OG2hTCkjd1Xi9XPzEOH1r42YQmTGq8YCkUSkk6KZA
5dnhLwN9pFquT9fQgrf4r1D5GJj3rqvj8JDr1sBmunArqY5u4gziSrIohcjLIZV0
cIMz/RUIMe/EAsNeiwzEteHAtf/WpMs+OfF94SIUrDlkPr0H0H3DER8l1HZAvE0e
eD3ZJ6njrF6UHQWDVrekSTB0clpVTTU9TMpe+gs2nnFww9G8As+WsW8xHVjVipJy
AwqBhiR+s7wlcbh2i0NQqt8GL9/jIFTmleiwsQIDAQABAoIBAHNyP8pgl/yyzKzk
/0871wUBMTQ7zji91dGCaFtJM0HrcDK4D/uOOPEv7nE1qDpKPLr5Me1pHUS7+NGw
EAPtlNhgUtew2JfppdIwyi5qeOPADoi7ud6AH8xHsxg+IMwC+JuP8WhzyUHoJj9y
PRi/pX94Mvy9qdE25HqKddjx1mLdaHhxqPkr16/em23uYZqm1lORsCPD3vTlthj7
WiEbBSqmpYvjj8iFP4yFk2N+LvuWgSilRzq1Af3qE7PUp4xhjmcOPs78Sag1T7nl
ww/pgqCegISABHik7j++/5T+UlI5cLsyp/XENU9zAd4kCIczwNKpun2bn+djJdft
ravyX4ECgYEA+k2mHfi1zwKF3wT+cJbf30+uXrJczK2yZ33//4RKnhBaq7nSbQAI
nhWz2JESBK0TEo0+L7yYYq3HnT9vcES5R1NxzruH9wXgxssSx3JUj6w1raXYPh3B
+1XpYQsa6/bo2LmBELEx47F8FQbNgD5dmTJ4jBrf6MV4rRh9h6Bs7UkCgYEA4M3K
eAw52c2MNMIxH/LxdOQtEBq5GMu3AQC8I64DSSRrAoiypfEgyTV6S4gWJ5TKgYfD
zclnOVJF+tITe3neO9wHoZp8iCjCnoijcT6p2cJ4IaW68LEHPOokWBk0EpLjF4p2
7sFi9+lUpXYXfCN7aMJ77QpGzB7dNsBf0KUxMCkCgYEAjw/mjGbk82bLwUaHby6s
0mQmk7V6WPpGZ+Sadx7TzzglutVAslA8nK5m1rdEBywtJINaMcqnhm8xEm15cj+1
blEBUVnaQpQ3fyf+mcR9FIknPRL3X7l+b/sQowjH4GqFd6m/XR0KGMwO0a3Lsyry
MGeqgtmxdMe5S6YdyXEmERECgYAgQsgklDSVIh9Vzux31kh6auhgoEUh3tJDbZSS
Vj2YeIZ21aE1mTYISglj34K2aW7qSc56sMWEf18VkKJFHQccdgYOVfo7HAZZ8+fo
r4J2gqb0xTDfq7gLMNrIXc2QQM4gKbnJp60JQM3p9NmH8huavBZGvSvNzTwXyGG3
so0tiQKBgGQXZaxaXhYUcxYHuCkQ3V4Vsj3ezlM92xXlP32SGFm3KgFhYy9kATxw
Cax1ytZzvlrKLQyQFVK1COs2rHt7W4cJ7op7C8zXfsigXCiejnS664oAuX8sQZID
x3WQZRiXlWejSMUAHuMwXrhGlltF3lw83+xAjnqsVp75kGS6OH61
-----END RSA PRIVATE KEY-----`,
  // The Actions runner sets all inputs to empty strings if not set.
  "INPUT_PERMISSION-ADMINISTRATION": "",
};

export const REPO_NAME = DEFAULT_ENV.GITHUB_REPOSITORY.split("/")[1];

// Authenticate with GitHub Actions OIDC instead of a private key.
export const OIDC_ENV = {
  GITHUB_SERVER_URL: "https://github.com",
  "INPUT_PRIVATE-KEY": "",
  INPUT_ENTERPRISE: "",
  INPUT_OWNER: "",
  INPUT_REPOSITORIES: "",
  ACTIONS_ID_TOKEN_REQUEST_TOKEN: "runner-token",
  OIDC_TEST_TOKEN: "oidc-token",
};

/** @param {string} payload */
export function mockOidcToken(payload) {
  const encoded = Buffer.from(payload).toString("base64url");
  return `eyJhbGciOiJSUzI1NiJ9.${encoded}.test-signature`;
}

export const OIDC_JWT_ENV = {
  ...OIDC_ENV,
  OIDC_TEST_TOKEN: mockOidcToken(
    JSON.stringify({
      sub: "repo:actions/create-github-app-token:ref:refs/heads/main",
      aud: "https://github.com/login/oauth",
      repository: "actions/create-github-app-token",
    }),
  ),
};

export const OIDC_OWNER_ENV = {
  ...OIDC_JWT_ENV,
  INPUT_OWNER: "smockle",
};

/**
 * Starts a local server that mimics the Actions OIDC token endpoint, because
 * `core.getIDToken()` uses `@actions/http-client`, which `MockAgent` can't intercept.
 */
async function startOidcServer() {
  const { createServer } = await import("node:http");
  /** @type {string[]} */
  const requests = [];
  const server = createServer((request, response) => {
    requests.push(`${request.method} ${request.url}`);
    const authorized = request.headers.authorization === "Bearer runner-token";
    response.writeHead(authorized ? 200 : 401, {
      "content-type": "application/json",
    });
    const body = authorized
      ? { value: process.env.OIDC_TEST_TOKEN }
      : { message: "Unauthorized" };
    response.end(JSON.stringify(body));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(undefined)));
  const { port } = /** @type {import("node:net").AddressInfo} */ (server.address());
  process.env.ACTIONS_ID_TOKEN_REQUEST_URL = `http://127.0.0.1:${port}/token?api-version=2.0`;

  // `core.getIDToken()` logs the token URL, so replace the random port to keep snapshots stable.
  const write = process.stdout.write.bind(process.stdout);
  process.stdout.write = /** @type {any} */ (
    (/** @type {unknown} */ chunk, /** @type {any[]} */ ...args) =>
      write(
        typeof chunk === "string" ? chunk.replaceAll(`127.0.0.1:${port}`, "127.0.0.1:<port>") : chunk,
        ...args
      )
  );

  return {
    requests,
    close: () => new Promise((resolve) => server.close(() => resolve(undefined))),
  };
}

async function runMain() {
  const { default: promise } = await import("../main.js");
  await promise;
}

// Input validation runs without the OIDC server or the request log.
export function testInputs(meta, options) {
  const env = { ...DEFAULT_ENV, ...options.env };
  return scenario(meta, { ...options, env }, async () => {
    await createMockAgent();
    // Missing repository context throws during import, before the action can call setFailed.
    try {
      await runMain();
    } catch (error) {
      if (!(error instanceof Error) || (env.GITHUB_REPOSITORY && env.GITHUB_REPOSITORY_OWNER)) throw error;
      console.error(error.message);
      process.exitCode = 1;
    }
  });
}

export function test(meta, options = {}) {
  const env = { ...DEFAULT_ENV, ...options.env };
  return scenario(meta, { ...options, env }, () => runWithMocks(env, options.setup));
}

function installationPath(env) {
  const enterprise = env.INPUT_ENTERPRISE?.trim();
  if (enterprise) return `/enterprises/${enterprise}/installation`;

  const owner = env.INPUT_OWNER?.trim();
  const first = env.INPUT_REPOSITORIES?.split(/[\n,]+/)
    .map((repository) => repository.trim())
    .find(Boolean);
  if (owner && !first) return `/users/${owner}/installation`;

  const repo = first?.split("/").pop() ?? env.GITHUB_REPOSITORY.split("/")[1];
  return `/repos/${owner || env.GITHUB_REPOSITORY_OWNER}/${encodeURIComponent(repo)}/installation`;
}

const json = { headers: { "content-type": "application/json" } };

/** @param {401 | 403 | 404 | 500} status */
export function mockInstallationError(status) {
  return async ({ installation }) => {
    if (status === 500) {
      installation.reply(status, "GitHub API not available");
      return;
    }

    const { STATUS_CODES } = await import("node:http");
    installation.reply(status, { message: STATUS_CODES[status] }, json);
  };
}

async function runWithMocks(env, setup) {
  const baseUrl = new URL(env["INPUT_GITHUB-API-URL"]);
  const basePath = baseUrl.pathname === "/" ? "" : baseUrl.pathname;
  const mockAgent = await createMockAgent({ enableCallHistory: true });
  const mockPool = mockAgent.get(baseUrl.origin);

  const oidcServer = env["INPUT_PRIVATE-KEY"] ? undefined : await startOidcServer();
  const clientIdQuery = oidcServer ? `?client_id=${env["INPUT_CLIENT-ID"]}` : "";
  const headers = {
    accept: "application/vnd.github.v3+json",
    "user-agent": "actions/create-github-app-token",
  };
  // Only OIDC has a deterministic authorization header.
  if (oidcServer) headers.authorization = `Bearer ${env.OIDC_TEST_TOKEN}`;

  const installationId = "123456";
  const installation = mockPool.intercept({
    path: `${basePath}${installationPath(env)}${clientIdQuery}`,
    method: "GET",
    headers,
  });
  const token = mockPool.intercept({
    path: `${basePath}/app/installations/${installationId}/access_tokens${clientIdQuery}`,
    method: "POST",
    headers,
  });

  // Undici consumes replies in order, so a retry gets the default success response.
  await setup?.({ installation, token });
  installation.reply(200, { id: installationId, app_slug: "github-actions" }, json);

  // Mock installation access token request
  const mockInstallationAccessToken =
    "ghs_16C7e42F292c6912E7710c838347Ae178B4a"; // This token is invalidated. It’s from https://docs.github.com/en/rest/apps/apps?apiVersion=2022-11-28#create-an-installation-access-token-for-an-app.
  const mockExpiresAt = "2016-07-11T22:14:10Z";

  token.reply(201, { token: mockInstallationAccessToken, expires_at: mockExpiresAt }, json);

  await runMain();

  if (oidcServer) {
    await oidcServer.close();
    console.log("--- OIDC REQUESTS ---");
    console.log(oidcServer.requests.join("\n"));
  }

  console.log("--- REQUESTS ---");
  const calls = mockAgent
    .getCallHistory()
    .calls()
    .map((call) => {
      const route = `${call.method} ${call.path}${new URL(call.fullUrl).search}`;
      if (call.method === "GET") return route;

      return `${route}\n${call.body}`;
    });

  console.log(calls.join("\n"));
}
