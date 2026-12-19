// The action requests write access to issues and read access to pull requests.
import { test } from "./main.js";

export default await test(import.meta, {
  env: {
    "INPUT_PERMISSION-ISSUES": "write",
    "INPUT_PERMISSION-PULL-REQUESTS": "read",
  },
});
