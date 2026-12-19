// Verify a 403 preserves the original error without printing decoded claims.
import { mockInstallationError, OIDC_OWNER_ENV, test } from "./main.js";

export default await test(import.meta, {
  expectedExitCode: 1,
  env: OIDC_OWNER_ENV,
  setup: mockInstallationError(403),
});
