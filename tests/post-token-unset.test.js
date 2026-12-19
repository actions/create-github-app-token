// The post step succeeds without revoking anything when no token was saved.
import { testPost } from "./post.js";

export default await testPost(import.meta, {
  env: { STATE_token: undefined },
});
