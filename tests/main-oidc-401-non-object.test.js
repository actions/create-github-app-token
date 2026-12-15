import { mockOidcInstallationError, OIDC_OWNER_ENV, test } from "./main.js";

// A JSON array is valid JSON but not a JWT claims object.
const payload = Buffer.from("[]").toString("base64url");
await test(mockOidcInstallationError(401), {
  ...OIDC_OWNER_ENV,
  OIDC_TEST_TOKEN: `eyJhbGciOiJSUzI1NiJ9.${payload}.test-signature`,
});
