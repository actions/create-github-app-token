// @ts-check

import * as core from "@actions/core";
import { createAppAuth } from "@octokit/auth-app";

import { getPermissionsFromInputs } from "./lib/get-permissions-from-inputs.js";
import { main } from "./lib/main.js";
import request, { ensureNativeProxySupport } from "./lib/request.js";

if (!process.env.GITHUB_REPOSITORY) {
  throw new Error("GITHUB_REPOSITORY missing, must be set to '<owner>/<repo>'");
}

if (!process.env.GITHUB_REPOSITORY_OWNER) {
  throw new Error("GITHUB_REPOSITORY_OWNER missing, must be set to '<owner>'");
}

async function run() {
  ensureNativeProxySupport();

  const clientId = core.getInput("client-id") || core.getInput("app-id");
  if (!clientId) {
    throw new Error("The 'client-id' (or deprecated 'app-id') input must be set to a non-empty string. If using a secret or variable, ensure it is available in this workflow context.");
  }
  const privateKey = core.getInput("private-key");
  if (!privateKey) {
    if (!process.env.ACTIONS_ID_TOKEN_REQUEST_URL || !process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN) {
      throw new Error("The 'private-key' input must be set to a non-empty string, or the workflow must have 'id-token: write' permissions to authenticate with OIDC. If using a secret or variable, ensure it is available in this workflow context.");
    }
    if (!core.getInput("client-id")) {
      throw new Error("The 'client-id' input is required for OIDC authentication. The deprecated 'app-id' input is only supported with 'private-key'.");
    }
  }
  const enterprise = core.getInput("enterprise");
  const owner = core.getInput("owner");
  const repositories = core
    .getInput("repositories")
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter((x) => x !== "");

  const skipTokenRevoke = core.getBooleanInput("skip-token-revoke");

  const permissions = getPermissionsFromInputs(process.env);

  return main(
    clientId,
    privateKey,
    enterprise,
    owner,
    repositories,
    permissions,
    core,
    createAppAuth,
    request,
    skipTokenRevoke,
  );
}

// Export promise for testing
export default run().catch((error) => {
  let message = error.message;
  if (error.oidcClaims) {
    const claimsGroup = "OIDC token claims";
    core.startGroup(claimsGroup);
    // The runner recognizes legacy commands anywhere in a line, even inside
    // JSON strings. Escape the prefix without changing the parsed claims.
    // https://github.com/actions/runner/issues/4692
    const claims = JSON.stringify(error.oidcClaims, null, 2);
    core.info(claims.replaceAll("##[", "##\\u005b"));
    core.endGroup();

    // Keep both groups on stdout so the runner can't interleave their contents.
    core.startGroup("Error details");
    console.log(error);
    core.endGroup();

    message = `HTTP ${error.status}: ${error.message}\nCheck whether the ${claimsGroup} in the step log match any of your GitHub App's trust policies.`;
  } else {
    console.error(error);
  }

  core.setFailed(message);
});
