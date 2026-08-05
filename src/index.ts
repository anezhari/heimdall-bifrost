// SPDX-License-Identifier: Apache-2.0
/**
 * Heimdall Bifrost entrypoint. Loads config + ruleset and starts the server.
 *
 *   Heimdall guards the Bifrost — the bridge to Claude. Every governed prompt
 *   crosses here and is judged allow or deny before it reaches the model.
 */

import { loadConfig, redactConfig } from "./config.ts";
import { log, setLogLevel } from "./logger.ts";
import { createRulesetManager } from "./rules/loader.ts";
import { createVerdictStore } from "./store.ts";
import { makeDeps, startServer } from "./server.ts";

async function main(): Promise<void> {
  const config = loadConfig();
  setLogLevel(config.logLevel);

  log.info("starting Heimdall Bifrost", { config: redactConfig(config) });

  if (!config.signingSecret && !config.allowUnsigned) {
    log.warn(
      "no HEIMDALL_SIGNING_SECRET set and HEIMDALL_ALLOW_UNSIGNED is false: " +
        "every request will be rejected as unsigned until you configure a secret. " +
        "For the initial (pre-secret) connection test, set HEIMDALL_ALLOW_UNSIGNED=true.",
    );
  }

  let rules;
  try {
    rules = createRulesetManager(config.rulesFile);
  } catch (e) {
    log.error("failed to load ruleset; refusing to start", {
      path: config.rulesFile,
      error: (e as Error).message,
    });
    process.exitCode = 1;
    return;
  }

  const deps = makeDeps(config, rules, { store: createVerdictStore() });
  const server = await startServer(deps);

  const shutdown = (signal: string) => {
    log.info("shutting down", { signal });
    rules.close();
    server
      .close()
      .then(() => process.exit(0))
      .catch(() => process.exit(1));
  };
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

main().catch((e) => {
  log.error("fatal error during startup", { error: (e as Error).message });
  process.exit(1);
});
