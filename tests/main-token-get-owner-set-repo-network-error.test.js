// Verify transient network errors are retried when getting a repository token.
import { test } from "./main.js";

export default await test(import.meta, {
  env: { INPUT_OWNER: "actions", INPUT_REPOSITORIES: "network-repo" },
  setup({ installation }) {
    installation.replyWithError(new TypeError("fetch failed"));
  },
});
