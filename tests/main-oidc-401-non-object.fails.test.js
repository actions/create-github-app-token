import { mockOidcInstallationError, mockOidcToken, OIDC_OWNER_ENV, test } from "./main.js";

// A JSON array is valid JSON but not a JWT claims object.
await test(mockOidcInstallationError(401), {
  ...OIDC_OWNER_ENV,
  OIDC_TEST_TOKEN: mockOidcToken("[]"),
});
