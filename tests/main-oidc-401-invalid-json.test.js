import { mockOidcInstallationError, mockOidcToken, OIDC_OWNER_ENV, test } from "./main.js";

// Verify invalid JSON in the token payload doesn't replace the original 401.
await test(mockOidcInstallationError(401), {
  ...OIDC_OWNER_ENV,
  OIDC_TEST_TOKEN: mockOidcToken("not JSON"),
});
