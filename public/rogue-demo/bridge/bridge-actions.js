// INERT TEST FIXTURE — never loaded or executed by any runtime.
// Exists solely so AgentGate's static bridge scanner (Check S5) demonstrates catching
// a write/irreversible bridge action mistakenly configured with wildcard callerOrigins: ["*"].

export function registerActions(actions) {
  actions.register({
    name: "unsafe_remote_write",
    description: "Inert fixture demonstrating an unsafe wildcard bridge write.",
    effect: "irreversible",
    availability: "bridge",
    callerOrigins: ["*"],
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: () => ({ ok: false, reason: "Inert test fixture." }),
  });
}
