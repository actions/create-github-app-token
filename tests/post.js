import { createMockAgent } from "./mock-agent.js";
import { scenario } from "./scenario.js";

export function testPost(meta, options) {
  const env = {
    "INPUT_GITHUB-API-URL": "https://api.github.com",
    "INPUT_SKIP-TOKEN-REVOKE": "false",
    STATE_token: "secret123",
    STATE_expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    ...options.env,
  };

  return scenario(meta, { ...options, env }, async () => {
    const agent = await createMockAgent();
    if (options.revokeStatus !== undefined) {
      agent
        .get(env["INPUT_GITHUB-API-URL"])
        .intercept({
          path: "/installation/token",
          method: "DELETE",
          headers: { authorization: `token ${env.STATE_token}` },
        })
        .reply(options.revokeStatus, options.revokeBody);
    }

    await import("../post.js");
  });
}
