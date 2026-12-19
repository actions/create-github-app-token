// An owner without a repository list requests access to all repositories in that installation.
import { DEFAULT_ENV, test } from "./main.js";

export default await test(import.meta, {
  env: { INPUT_OWNER: DEFAULT_ENV.GITHUB_REPOSITORY_OWNER },
});
