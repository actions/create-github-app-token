process.env.GITHUB_REPOSITORY = "actions/create-github-app-token";
process.env.GITHUB_REPOSITORY_OWNER = "actions";
process.env.HTTPS_PROXY = "http://127.0.0.1:3128";

const originalConsoleError = console.error;
console.error = (...args) => {
  originalConsoleError(
    ...args.map((arg) => (arg instanceof Error ? arg.message : arg)),
  );
};

const { default: promise } = await import("../main.js");
await promise;
