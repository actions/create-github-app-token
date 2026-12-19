// A JSON array is valid JSON but not a JWT claims object.
import { mockInstallationError, mockOidcToken, OIDC_OWNER_ENV, test } from "./main.js";

export default await test(import.meta, {
  expectedExitCode: 1,
  env: { ...OIDC_OWNER_ENV, OIDC_TEST_TOKEN: mockOidcToken("[]") },
  setup: mockInstallationError(401),
});
