// The post step fails before revocation if a proxy is configured without native Node.js proxy support.
import { testPost } from "./post.js";

export default await testPost(import.meta, {
  expectedExitCode: 1,
  messageOnly: true,
  env: { HTTPS_PROXY: "http://127.0.0.1:3128" },
});
