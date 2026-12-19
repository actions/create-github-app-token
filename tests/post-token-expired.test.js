// The post step skips revocation when the token has already expired.
import { testPost } from "./post.js";

export default await testPost(import.meta, {
  env: { STATE_expiresAt: new Date(Date.now() - 60 * 60 * 1000).toISOString() },
});
