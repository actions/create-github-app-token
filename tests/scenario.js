// The runner imports the expectation. Only the standalone child runs the setup and action.
export async function scenario(meta, { expectedExitCode = 0, env, messageOnly }, run) {
  if (typeof meta?.main !== "boolean") {
    throw new TypeError("Pass import.meta as the first argument to the scenario helper");
  }

  if (meta.main) {
    for (const [key, value] of Object.entries(env ?? {})) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }

    if (messageOnly) {
      const error = console.error;
      console.error = (...args) =>
        error(...args.map((arg) => (arg instanceof Error ? arg.message : arg)));
    }

    await run();
  }

  return { expectedExitCode };
}
