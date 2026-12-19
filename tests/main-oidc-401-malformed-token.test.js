// Verify malformed OIDC tokens preserve the original 401 without adding claims.
import { mockInstallationError, OIDC_OWNER_ENV, test } from "./main.js";

export default await test(import.meta, {
  expectedExitCode: 1,
  env: { ...OIDC_OWNER_ENV, OIDC_TEST_TOKEN: "not-a-jwt" },
  setup: mockInstallationError(401),
});
