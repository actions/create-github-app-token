import { mockOidcInstallationError, OIDC_OWNER_ENV, test } from "./main.js";

// Verify a 401 during installation lookup includes the decoded OIDC claims.
await test(mockOidcInstallationError(401), OIDC_OWNER_ENV);
