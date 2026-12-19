// Verify `main` exits with an error when OIDC authentication is used with the `enterprise` input.
import { OIDC_ENV, testInputs } from "./main.js";

export default await testInputs(import.meta, {
  expectedExitCode: 1,
  messageOnly: true,
  env: {
    ...OIDC_ENV,
    ACTIONS_ID_TOKEN_REQUEST_URL: "https://oidc.example/token",
    INPUT_ENTERPRISE: "test-enterprise",
  },
});
