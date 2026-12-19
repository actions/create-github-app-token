// Without a private key or OIDC access, the action explains both authentication options.
import { testInputs } from "./main.js";

export default await testInputs(import.meta, {
  expectedExitCode: 1,
  messageOnly: true,
  env: {
    "INPUT_PRIVATE-KEY": "",
    ACTIONS_ID_TOKEN_REQUEST_URL: undefined,
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: undefined,
  },
});
