import { mockOidcInstallationError, OIDC_OWNER_ENV, test } from "./main.js";

// Verify invalid JSON in the token payload doesn't replace the original 401.
const payload = Buffer.from("not JSON").toString("base64url");
await test(mockOidcInstallationError(401), {
  ...OIDC_OWNER_ENV,
  OIDC_TEST_TOKEN: `eyJhbGciOiJSUzI1NiJ9.${payload}.test-signature`,
});
