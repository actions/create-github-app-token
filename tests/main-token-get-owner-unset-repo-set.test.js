// A bare repository name defaults to the owner of the workflow's repository.
import { REPO_NAME, test } from "./main.js";

export default await test(import.meta, {
  env: { INPUT_REPOSITORIES: REPO_NAME },
});
