// Verify the deprecated `app-id` input is rejected for OIDC authentication.
import { OIDC_ENV, testInputs } from "./main.js";

export default await testInputs(import.meta, {
  expectedExitCode: 1,
  messageOnly: true,
  env: {
    ...OIDC_ENV,
    "INPUT_CLIENT-ID": "",
    "INPUT_APP-ID": "123456",
    ACTIONS_ID_TOKEN_REQUEST_URL: "https://oidc.example/token",
  },
});
