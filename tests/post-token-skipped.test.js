// The post step leaves the token active when the workflow opts out of revocation.
import { testPost } from "./post.js";

export default await testPost(import.meta, {
  env: { "INPUT_SKIP-TOKEN-REVOKE": "true" },
});
