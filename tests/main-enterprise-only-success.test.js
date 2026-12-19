// Verify `main` successfully obtains a token when only the `enterprise` input is set.
import { test } from "./main.js";

export default await test(import.meta, {
  env: { INPUT_ENTERPRISE: "test-enterprise" },
});
