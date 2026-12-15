// @ts-check

/**
 * Creates an auth strategy compatible with `@octokit/auth-app` that authenticates
 * as a GitHub App using a GitHub Actions OIDC token instead of a private key.
 *
 * @param {string} clientId
 * @param {Pick<import("@actions/core"), "getIDToken">} core
 * @param {import("@octokit/request").request} request
 */
export async function createOidcAuth(clientId, core, request) {
  const audience = `${process.env.GITHUB_SERVER_URL || "https://github.com"}/login/oauth`;
  const token = await core.getIDToken(audience);

  const attachOidcClaims = (error) => {
    if (error?.status !== 401) {
      return error;
    }

    const segments = token.split(".");
    if (segments.length !== 3 || !segments[1]) {
      return error;
    }

    try {
      const payload = segments[1];
      const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
      if (claims === null || typeof claims !== "object" || Array.isArray(claims)) {
        return error;
      }

      Object.defineProperty(error, "oidcClaims", { value: claims });
    } catch {
      // Preserve the original 401 if the token cannot be decoded as JSON.
    }

    return error;
  };

  /**
   * @param {{ installationId: number, repositoryNames?: string[], permissions?: Record<string, string> }} options
   */
  const auth = async ({ installationId, repositoryNames, permissions }) => {
    try {
      const { data } = await request(
        "POST /app/installations/{installation_id}/access_tokens{?client_id}",
        {
          installation_id: installationId,
          client_id: clientId,
          repositories: repositoryNames,
          permissions,
          headers: { authorization: `Bearer ${token}` },
        },
      );

      return { token: data.token, expiresAt: data.expires_at };
    } catch (error) {
      throw attachOidcClaims(error);
    }
  };

  /**
   * @param {import("@octokit/request").request} hookRequest
   * @param {string} route
   * @param {Record<string, unknown>} [parameters]
   */
  auth.hook = async (hookRequest, route, parameters) => {
    try {
      const endpoint = hookRequest.endpoint(route, parameters);
      const url = new URL(endpoint.url);
      url.searchParams.set("client_id", clientId);
      endpoint.url = url.toString();
      endpoint.headers.authorization = `Bearer ${token}`;
      return await hookRequest(endpoint);
    } catch (error) {
      throw attachOidcClaims(error);
    }
  };

  return auth;
}
