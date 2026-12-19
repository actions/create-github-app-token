// Verify `client-id` takes precedence when both `client-id` and `app-id` are set
import { test } from "./main.js";

export default await test(import.meta, {
  env: {
    "INPUT_CLIENT-ID": "Iv1.0123456789abcdef",
    "INPUT_APP-ID": "123456",
  },
});
