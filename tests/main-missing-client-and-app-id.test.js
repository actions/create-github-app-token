// Verify `main` exits with an error when neither `client-id` nor `app-id` is set.
import { testInputs } from "./main.js";

export default await testInputs(import.meta, {
  expectedExitCode: 1,
  messageOnly: true,
  env: { "INPUT_CLIENT-ID": "", "INPUT_APP-ID": "" },
});
