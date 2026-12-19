export async function createMockAgent(options) {
  // Importing Undici initializes its global dispatcher, so only load it in the child.
  const { install, MockAgent, setGlobalDispatcher } = await import("undici");
  // Ensure MockAgent intercepts requests made through global fetch.
  install();
  const mockAgent = new MockAgent(options);
  mockAgent.disableNetConnect();
  setGlobalDispatcher(mockAgent);

  return mockAgent;
}
