// Verify `main` works correctly when `private-key` input has escaped newlines
import { DEFAULT_ENV, test } from "./main.js";

export default await test(import.meta, {
  env: {
    "INPUT_PRIVATE-KEY": DEFAULT_ENV["INPUT_PRIVATE-KEY"].replace(/\n/g, "\\n"),
  },
});
