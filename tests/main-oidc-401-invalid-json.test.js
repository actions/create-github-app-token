// Verify invalid JSON in the token payload doesn't replace the original 401.
import { mockInstallationError, mockOidcToken, OIDC_OWNER_ENV, test } from "./main.js";

export default await test(import.meta, {
  expectedExitCode: 1,
  env: { ...OIDC_OWNER_ENV, OIDC_TEST_TOKEN: mockOidcToken("not JSON") },
  setup: mockInstallationError(401),
});
