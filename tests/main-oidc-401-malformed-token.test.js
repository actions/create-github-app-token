import { mockOidcInstallationError, OIDC_OWNER_ENV, test } from "./main.js";

// Verify malformed OIDC tokens preserve the original 401 without adding claims.
await test(mockOidcInstallationError(401), {
  ...OIDC_OWNER_ENV,
  OIDC_TEST_TOKEN: "not-a-jwt",
});
