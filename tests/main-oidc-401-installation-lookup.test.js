// Verify a 401 during installation lookup includes the decoded OIDC claims.
import { mockInstallationError, OIDC_OWNER_ENV, test } from "./main.js";

export default await test(import.meta, {
  expectedExitCode: 1,
  env: OIDC_OWNER_ENV,
  setup: mockInstallationError(401),
});
