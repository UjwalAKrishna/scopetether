import { spawn } from "node:child_process";
import { constants } from "node:os";

/** Variables that point common HTTP clients at the proxy and make them trust the CA. */
export function proxyEnvironment(
  port: number,
  caFile: string,
): Record<string, string> {
  const proxy = `http://127.0.0.1:${port}`;
  return {
    HTTP_PROXY: proxy,
    HTTPS_PROXY: proxy,
    ALL_PROXY: proxy,
    http_proxy: proxy,
    https_proxy: proxy,
    all_proxy: proxy,
    // An inherited exception list would be a way around the proxy.
    NO_PROXY: "",
    no_proxy: "",
    NODE_USE_ENV_PROXY: "1",
    NODE_EXTRA_CA_CERTS: caFile,
    SSL_CERT_FILE: caFile,
    CURL_CA_BUNDLE: caFile,
    REQUESTS_CA_BUNDLE: caFile,
    GIT_SSL_CAINFO: caFile,
    AWS_CA_BUNDLE: caFile,
    SCOPETETHER_PROXY: proxy,
    SCOPETETHER_CA: caFile,
  };
}

function childEnvironment(
  env: NodeJS.ProcessEnv,
  added: Record<string, string>,
): NodeJS.ProcessEnv {
  // Windows ignores case in names, so an old value under another spelling could win.
  const replaced = new Set(Object.keys(added).map((key) => key.toLowerCase()));
  return {
    ...Object.fromEntries(
      Object.entries(env).filter(([key]) => !replaced.has(key.toLowerCase())),
    ),
    ...added,
  };
}

/**
 * Signals that a terminal sends to everything running in it. On Windows these are Ctrl-C,
 * Ctrl-Break and closing the window. Elsewhere SIGHUP is left alone, because nohup relies on it.
 */
export const TERMINAL_SIGNALS: NodeJS.Signals[] =
  process.platform === "win32" ? ["SIGINT", "SIGBREAK", "SIGHUP"] : ["SIGINT"];

/** Runs a command with inherited standard streams and returns its exit code. */
export function runChild(
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  added: Record<string, string>,
): Promise<number> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: "inherit",
      env: childEnvironment(env, added),
    });
    // These reach the child as well. Wait for it to finish instead of leaving first.
    const onInterrupt = () => {};
    const onTerminate = () => child.kill("SIGTERM");
    for (const name of TERMINAL_SIGNALS) process.on(name, onInterrupt);
    process.on("SIGTERM", onTerminate);
    const cleanUp = () => {
      for (const name of TERMINAL_SIGNALS) process.off(name, onInterrupt);
      process.off("SIGTERM", onTerminate);
    };
    child.on("error", (error: NodeJS.ErrnoException) => {
      cleanUp();
      const hint =
        process.platform === "win32"
          ? ' (for a .cmd or .bat file, use "cmd /c")'
          : "";
      reject(
        new Error(`Could not start "${command}": ${error.code}${hint}`, {
          cause: error,
        }),
      );
    });
    child.on("close", (code, signal) => {
      cleanUp();
      resolve(code ?? 128 + (signal ? constants.signals[signal] : 0));
    });
  });
}
