// Token creation fails if a proxy is configured without native Node.js proxy support.
import { testInputs } from "./main.js";

export default await testInputs(import.meta, {
  expectedExitCode: 1,
  messageOnly: true,
  env: { HTTPS_PROXY: "http://127.0.0.1:3128" },
});
