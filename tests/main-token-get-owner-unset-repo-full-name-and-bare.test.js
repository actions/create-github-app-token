// Full and bare repository names can share the workflow's default owner.
import { DEFAULT_ENV, test } from "./main.js";

export default await test(import.meta, {
  env: {
    INPUT_REPOSITORIES: `${DEFAULT_ENV.GITHUB_REPOSITORY},toolkit`,
  },
});

