// The action retries with the server's clock when GitHub rejects the JWT's issued-at time.
import { mock } from "node:test";

import { test } from "./main.js";

export default await test(import.meta, {
  env: { INPUT_OWNER: "actions", INPUT_REPOSITORIES: "failed-repo" },
  setup({ installation }) {
    mock.timers.enable({ apis: ["Date"], now: 0 });
    installation.reply(({ headers }) => {
      const [, jwt] = (headers.authorization || "").split(" ");
      const payload = JSON.parse(
        Buffer.from(jwt.split(".")[1], "base64").toString(),
      );

      if (payload.iat < 0) {
        return {
          statusCode: 401,
          data: {
            message:
              "'Issued at' claim ('iat') must be an Integer representing the time that the assertion was issued.",
          },
          responseOptions: {
            headers: {
              "content-type": "application/json",
              date: new Date(Date.now() + 30000).toUTCString(),
            },
          },
        };
      }

      return {
        statusCode: 200,
        data: { id: "123456", app_slug: "github-actions" },
        responseOptions: {
          headers: {
            "content-type": "application/json",
          },
        },
      };
    }).times(2);
  },
}).finally(() => {
  if (import.meta.main) mock.timers.reset();
});
