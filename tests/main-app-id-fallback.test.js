// Verify `main` falls back to `app-id` when `client-id` is not set
import { test } from "./main.js";

export default await test(import.meta, {
  env: {
    "INPUT_CLIENT-ID": "",
    "INPUT_APP-ID": "123456",
  },
});
