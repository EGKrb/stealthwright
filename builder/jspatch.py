"""Patches of the Playwright driver (playwright-core's lib/coreBundle.js).

The bundle is not minified: every module starts with a `// <path>` comment, so each patch is
scoped to one module and its anchor has to occur there exactly as many times as expected.
A patch that does not find its anchor stops the build: a Playwright release that moved the
code is reported, never half patched.
"""

from __future__ import annotations

import re
import secrets
import string
from dataclasses import dataclass, field

CR_PAGE = "packages/playwright-core/src/server/chromium/crPage.ts"
CR_EXECUTION_CONTEXT = "packages/playwright-core/src/server/chromium/crExecutionContext.ts"
CR_SERVICE_WORKER = "packages/playwright-core/src/server/chromium/crServiceWorker.ts"
CHROMIUM = "packages/playwright-core/src/server/chromium/chromium.ts"
CHROMIUM_SWITCHES = "packages/playwright-core/src/server/chromium/chromiumSwitches.ts"
VALIDATOR = "packages/protocol/src/validator.ts"
FRAME_DISPATCHER = "packages/playwright-core/src/server/dispatchers/frameDispatcher.ts"
PAGE_DISPATCHER = "packages/playwright-core/src/server/dispatchers/pageDispatcher.ts"
CONTEXT_DISPATCHER = "packages/playwright-core/src/server/dispatchers/browserContextDispatcher.ts"
CR_BROWSER = "packages/playwright-core/src/server/chromium/crBrowser.ts"
BROWSER_CONTEXT = "packages/playwright-core/src/server/browserContext.ts"
BROWSER_TYPE = "packages/playwright-core/src/server/browserType.ts"
SCREENSHOTTER = "packages/playwright-core/src/server/screenshotter.ts"
BINDINGS_CONTROLLER_SOURCE = "packages/playwright-core/src/generated/bindingsControllerSource.ts"
TRACING = "packages/playwright-core/src/server/trace/recorder/tracing.ts"


class PatchError(RuntimeError):
    pass


@dataclass
class Patch:
    name: str
    module: str | None  # None: the whole bundle
    old: str
    new: str
    count: int | None = 1  # None: at least once


@dataclass
class PatchReport:
    applied: list[str] = field(default_factory=list)
    binding_name: str = ""
    controller_name: str = ""


def _random_identifier(length: int = 14) -> str:
    """A JS identifier that does not look like a tool name."""
    letters = string.ascii_lowercase
    return "_" + "".join(secrets.choice(letters) for _ in range(length))


def _module_span(bundle: str, module: str) -> tuple[int, int]:
    header = f"// {module}\n"
    start = bundle.find(header)
    if start < 0:
        raise PatchError(f"module {module} not found in the bundle")
    if bundle.find(header, start + 1) >= 0:
        raise PatchError(f"module {module} occurs twice in the bundle")
    following = re.compile(r"^// packages/", re.M).search(bundle, start + len(header))
    return start, following.start() if following else len(bundle)


def apply_patch(bundle: str, patch: Patch) -> str:
    start, end = _module_span(bundle, patch.module) if patch.module else (0, len(bundle))
    region = bundle[start:end]
    found = region.count(patch.old)
    if (patch.count is None and found == 0) or (patch.count is not None and found != patch.count):
        expected = "at least 1" if patch.count is None else str(patch.count)
        raise PatchError(f"patch '{patch.name}': anchor found {found} times in {patch.module or 'the bundle'}, expected {expected}")
    return bundle[:start] + region.replace(patch.old, patch.new) + bundle[end:]


# The main world of a frame has no CDP command of its own without Runtime.enable. Its id is read
# from the RemoteObjectId of the frame's document resolved in the main world: V8 serializes it as
# "<isolate>.<context id>.<object id>".
WORKER_CONTEXT_HELPER = """\
async function swDiscoverWorkerContext(session) {
  for (let attempt = 0; attempt < 100; ++attempt) {
    let response;
    try {
      response = await session.send("Runtime.evaluate", { expression: "globalThis" });
    } catch (e) {
      if (isSessionClosedError(e))
        return null;
    }
    const objectId = response?.result?.objectId;
    if (objectId) {
      session.send("Runtime.releaseObject", { objectId }).catch(() => {
      });
      const contextId = parseInt(objectId.split(".")[1], 10);
      if (Number.isFinite(contextId))
        return new CRExecutionContext(session, { id: contextId });
    }
    await new Promise((f) => setTimeout(f, 20));
  }
  return null;
}
"""

CREATE_CONTEXTS_METHOD = """\
      async _swCreateContexts(frame) {
        const frameId = frame._id;
        const token = {};
        if (!this._swContextTokens)
          this._swContextTokens = /* @__PURE__ */ new Map();
        this._swContextTokens.set(frameId, token);
        const isStale = () => this._swContextTokens.get(frameId) !== token || this._page.frameManager.frame(frameId) !== frame;
        for (const [contextId, context] of this._contextIdToContext) {
          if (this._page.frameManager.frame(context.frame._id) !== context.frame)
            this._contextIdToContext.delete(contextId);
        }
        const worldName = this._crPage.utilityWorldName;
        const isolated = await this._client.send("Page.createIsolatedWorld", { frameId, grantUniveralAccess: true, worldName }).catch(() => null);
        if (!isolated || isStale())
          return;
        this._onExecutionContextCreated({ id: isolated.executionContextId, name: worldName, auxData: { frameId, isDefault: false } });
        const documentObject = await this._client.send("Runtime.evaluate", { expression: "document", contextId: isolated.executionContextId }).catch(() => null);
        const documentObjectId = documentObject?.result?.objectId;
        if (!documentObjectId || isStale())
          return;
        const described = await this._client.send("DOM.describeNode", { objectId: documentObjectId }).catch(() => null);
        this._client.send("Runtime.releaseObject", { objectId: documentObjectId }).catch(() => {
        });
        if (!described || isStale())
          return;
        const resolved = await this._client.send("DOM.resolveNode", { backendNodeId: described.node.backendNodeId }).catch(() => null);
        const mainObjectId = resolved?.object?.objectId;
        if (!mainObjectId || isStale())
          return;
        this._client.send("Runtime.releaseObject", { objectId: mainObjectId }).catch(() => {
        });
        const mainContextId = parseInt(mainObjectId.split(".")[1], 10);
        if (!Number.isFinite(mainContextId))
          return;
        this._onExecutionContextCreated({ id: mainContextId, name: "", auxData: { frameId, isDefault: true } });
        if (this._crPage._browserContext.needsPlaywrightBinding())
          await this._swAddBinding(mainContextId);
      }
      async _swAddBinding(executionContextId) {
        await Promise.all([
          this._client.send("Runtime.addBinding", { name: PageBinding.kBindingName, executionContextId }).catch(() => {
          }),
          this._client.send("Runtime.evaluate", { expression: `globalThis[${JSON.stringify(kBindingsControllerProperty)}]?.swFlushPending?.()`, contextId: executionContextId }).catch(() => {
          })
        ]);
      }
      async _swUpdateEventDomains() {
        if (!this._swEventDomains) {
          this._swEventDomains = new SwEventDomains(
            this._client,
            (message) => this._page.addConsoleMessage(null, message.type, message.args || [], message.location, message.args ? void 0 : message.text, message.timestamp || Date.now()),
            (pageError) => this._page.addPageError(pageError.error, pageError.location),
            (payload, session) => {
              const frame = payload.auxData?.isDefault ? this._page.frameManager.frame(payload.auxData.frameId) : null;
              return frame ? new FrameExecutionContext(new CRExecutionContext(session, payload), frame, "main") : null;
            }
          );
        }
        const wantsConsole = swWantsEvent(this._page, "console");
        const wantsPageErrors = swWantsEvent(this._page, "pageError");
        for (const session of this._swWorkerEventDomains?.keys() || []) {
          if (session._closed)
            this._swWorkerEventDomains.delete(session);
        }
        const domains = [this._swEventDomains, ...(this._swWorkerEventDomains?.values() || [])];
        await Promise.all(domains.map((d) => d.update(wantsConsole, wantsPageErrors)));
      }
"""

# Console messages and page errors, without the Runtime domain. Both cost the page time it can
# measure (Console: every console call is sent to the driver; Debugger pausing on uncaught
# exceptions: every throw predicts whether it is caught), so each one is switched on only while a
# client listens to the event.
EVENT_DOMAINS_HELPER = """\
function swSetEventInterest(context, event, key, page, enabled) {
  if (event !== "console" && event !== "pageError")
    return Promise.resolve();
  if (!context._swInterest)
    context._swInterest = { console: /* @__PURE__ */ new Map(), pageError: /* @__PURE__ */ new Map() };
  if (enabled)
    context._swInterest[event].set(key, page);
  else
    context._swInterest[event].delete(key);
  return Promise.all([
    ...context.pages().map((p) => p.delegate._swUpdateEventDomains?.().catch(() => {
    })),
    ...(context.serviceWorkers?.() || []).map((w) => w._swUpdateEventDomains?.().catch(() => {
    }))
  ]);
}
function swContextWants(context, event) {
  const interest = context._swInterest?.[event];
  if (!interest)
    return false;
  for (const scope of interest.values()) {
    if (!scope)
      return true;
  }
  return false;
}
function swWantsEvent(page, event) {
  const interest = page.browserContext._swInterest?.[event];
  if (!interest)
    return false;
  for (const scope of interest.values()) {
    if (!scope || scope === page)
      return true;
  }
  return false;
}
var swConsoleTypes = { log: "log", info: "info", warning: "warning", error: "error", debug: "debug" };
// STEALTHWRIGHT_CONSOLE_ARGS=1: console messages with their arguments, from the Runtime domain
// (about six times the cost of a console call the Console domain has, which a page can time), on
// a second session of the target so that the driver's own session never enables it.
var swConsoleArgs = process.env.STEALTHWRIGHT_CONSOLE_ARGS === "1";
async function swSideSession(session) {
  const connection = session._connection;
  if (!connection._swSideBrowser) {
    connection._swSideBrowser = connection.rootSession.send("Target.attachToBrowserTarget").then(
      ({ sessionId }) => connection.rootSession.createChildSession(sessionId),
      (error) => {
        connection._swSideBrowser = null;
        throw error;
      }
    );
  }
  const browser = await connection._swSideBrowser;
  const { targetInfo } = await session.send("Target.getTargetInfo");
  const { sessionId } = await browser.send("Target.attachToTarget", { targetId: targetInfo.targetId, flatten: true });
  return {
    session: browser.createChildSession(sessionId),
    close: () => browser.send("Target.detachFromTarget", { sessionId }).catch(() => {
    }).then(() => browser.disposeChildSession(sessionId))
  };
}
var SwEventDomains = class {
  constructor(session, onConsole, onPageError, contextFor) {
    this._session = session;
    this._onConsole = onConsole;
    this._contextFor = contextFor;
    this._args = null;
    this._argsGeneration = 0;
    this._console = false;
    this._consoleReady = false;
    this._pageErrors = false;
    session.on("Console.messageAdded", (event) => {
      if (!this._consoleReady)
        return;
      const m = event.message;
      onConsole({
        type: swConsoleTypes[m.level] || "log",
        text: m.text,
        location: { url: m.url || "", lineNumber: Math.max((m.line || 1) - 1, 0), columnNumber: Math.max((m.column || 1) - 1, 0) }
      });
    });
    // A new main document after Console.enable was sent logs after it: not a replay, even when its
    // messages come before the response (a navigation to another renderer process answers late).
    session.on("Page.frameNavigated", (event) => {
      if (this._console && !event.frame.parentId)
        this._consoleReady = true;
    });
    session.on("Debugger.paused", (event) => {
      session.send("Debugger.resume").catch(() => {
      });
      if (!this._pageErrors || event.reason !== "exception" && event.reason !== "promiseRejection" || !event.data)
        return;
      const frame = event.callFrames?.[0];
      onPageError({
        error: exceptionToError({ exception: event.data }),
        location: frame ? { url: frame.url || "", lineNumber: frame.location.lineNumber, columnNumber: frame.location.columnNumber } : { url: "", lineNumber: 0, columnNumber: 0 }
      });
    });
  }
  async update(wantsConsole, wantsPageErrors) {
    const promises = [];
    if (wantsConsole !== this._console && swConsoleArgs && this._contextFor) {
      this._console = wantsConsole;
      promises.push(wantsConsole ? this._openArgs() : this._closeArgs());
    } else if (wantsConsole !== this._console) {
      this._console = wantsConsole;
      this._consoleReady = false;
      if (wantsConsole) {
        // Console.enable replays the messages already stored: they arrive before its response.
        promises.push(this._session.send("Console.enable").then(() => {
          this._consoleReady = this._console;
        }, () => {
        }));
      } else {
        promises.push(this._session.send("Console.disable").catch(() => {
        }));
      }
    }
    if (wantsPageErrors !== this._pageErrors) {
      this._pageErrors = wantsPageErrors;
      if (wantsPageErrors) {
        promises.push(this._session.send("Debugger.enable").catch(() => {
        }));
        promises.push(this._session.send("Debugger.setBreakpointsActive", { active: false }).catch(() => {
        }));
        promises.push(this._session.send("Debugger.setPauseOnExceptions", { state: "uncaught" }).catch(() => {
        }));
      } else {
        promises.push(this._session.send("Debugger.disable").catch(() => {
        }));
      }
    }
    await Promise.all(promises);
  }
  async _openArgs() {
    const generation = ++this._argsGeneration;
    let side;
    try {
      side = await swSideSession(this._session);
    } catch (e) {
      return;
    }
    if (generation !== this._argsGeneration) {
      await side.close();
      return;
    }
    this._args = side;
    const payloads = /* @__PURE__ */ new Map();
    const contexts = /* @__PURE__ */ new Map();
    side.session.on("Runtime.executionContextCreated", ({ context }) => payloads.set(context.id, context));
    side.session.on("Runtime.executionContextDestroyed", ({ executionContextId }) => {
      payloads.delete(executionContextId);
      contexts.delete(executionContextId);
    });
    side.session.on("Runtime.executionContextsCleared", () => {
      payloads.clear();
      contexts.clear();
    });
    side.session.on("Runtime.consoleAPICalled", (event) => {
      const payload = payloads.get(event.executionContextId);
      if (!payload)
        return;
      if (!contexts.has(payload.id))
        contexts.set(payload.id, this._contextFor(payload, side.session));
      const context = contexts.get(payload.id);
      if (!context)
        return;
      this._onConsole({
        type: event.type,
        args: event.args.map((arg) => createHandle(context, arg)),
        location: stackTraceToLocation(event.stackTrace),
        timestamp: event.timestamp
      });
    });
    await side.session.send("Runtime.enable").catch(() => {
    });
  }
  async _closeArgs() {
    ++this._argsGeneration;
    const side = this._args;
    this._args = null;
    if (side)
      await side.close();
  }
};
"""

# Headless Chrome says HeadlessChrome/ in its user agent; its client hints are those of Chrome.
# Overriding the user agent alone empties the client hints, so the real ones are read once, in a
# file:// page (a secure context) of a throwaway browser context, and sent along with it.
USER_AGENT_HELPER = """\
async function swReadUserAgentMetadata(connection) {
  const root = connection.rootSession;
  const { sessionId: browserSessionId } = await root.send("Target.attachToBrowserTarget");
  const browserSession = root.createChildSession(browserSessionId);
  let browserContextId;
  try {
    ({ browserContextId } = await browserSession.send("Target.createBrowserContext", { disposeOnDetach: true }));
    const url = require("url").pathToFileURL(require("path").join(__dirname, "..", "package.json")).href;
    const { targetId } = await browserSession.send("Target.createTarget", { url, browserContextId });
    const { sessionId } = await browserSession.send("Target.attachToTarget", { targetId, flatten: true });
    const page = browserSession.createChildSession(sessionId);
    try {
      const expression = `location.protocol !== "file:" || !navigator.userAgentData ? null : navigator.userAgentData.getHighEntropyValues(["architecture", "bitness", "formFactors", "fullVersionList", "model", "platformVersion", "uaFullVersion", "wow64"]).then((v) => ({ brands: v.brands, fullVersionList: v.fullVersionList, fullVersion: v.uaFullVersion, platform: v.platform, platformVersion: v.platformVersion, architecture: v.architecture, model: v.model, mobile: v.mobile, bitness: v.bitness, wow64: v.wow64, formFactors: v.formFactors }))`;
      for (let attempt = 0; attempt < 100; ++attempt) {
        const response = await page.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }).catch(() => null);
        const metadata = response?.result?.value;
        if (metadata && metadata.brands?.length)
          return metadata;
        await new Promise((f) => setTimeout(f, 20));
      }
      return null;
    } finally {
      page.dispose();
    }
  } finally {
    if (browserContextId)
      await browserSession.send("Target.disposeBrowserContext", { browserContextId }).catch(() => {
      });
    await root.send("Target.detachFromTarget", { sessionId: browserSessionId }).catch(() => {
    });
    browserSession.dispose();
  }
}
function swLaunchSetting(launchOptions, name) {
  let value;
  for (const argument of launchOptions?.args || []) {
    if (argument.startsWith(`--stealthwright-${name}=`))
      value = argument.slice(`--stealthwright-${name}=`.length);
  }
  return value;
}
function swEmulateSharedWorker(session, context, browser) {
  const options = context._options;
  if (!(swEmulatesIdentity(browser) || options.userAgent || options.locale || options.timezoneId))
    return false;
  swHardwareConcurrencyOverride(session, browser);
  if (options.userAgent || options.locale || browser._swUserAgent)
    session.send("Emulation.setUserAgentOverride", swUserAgentOverride(options, browser)).catch(() => {
    });
  if (options.locale)
    session.send("Emulation.setLocaleOverride", { locale: options.locale }).catch(() => {
    });
  if (options.timezoneId)
    session.send("Emulation.setTimezoneOverride", { timezoneId: options.timezoneId }).catch(() => {
    });
  session.send("Runtime.runIfWaitingForDebugger").catch(() => {
  });
  return true;
}
function swEmulatesIdentity(browser) {
  return !!(browser._swUserAgent || browser._swHardwareConcurrency);
}
function swHardwareConcurrencyOverride(session, browser) {
  if (browser._swHardwareConcurrency)
    session.send("Emulation.setHardwareConcurrencyOverride", { hardwareConcurrency: browser._swHardwareConcurrency }).catch(() => {
    });
}
function swUserAgentOverride(options, browser) {
  if (!options.userAgent && browser._swUserAgent)
    return { userAgent: browser._swUserAgent, acceptLanguage: options.locale, userAgentMetadata: browser._swUserAgentMetadata };
  return { userAgent: options.userAgent || "", acceptLanguage: options.locale, userAgentMetadata: calculateUserAgentMetadata(options) };
}
"""

HEADLESS_USER_AGENT_BODY = """\
          const swMetadata = await swReadUserAgentMetadata(connection).catch(() => null);
          if (swMetadata) {
            swCleanMetadata(swMetadata);
            browser._swUserAgent = version3.userAgent.replace(/HeadlessChrome\\/(\\d+)[\\d.]*/, "Chrome/$1.0.0.0");
            browser._swUserAgentMetadata = swMetadata;
            browser._userAgent = browser._swUserAgent;
          }
        }
"""

# Headless: a screen with the work area of the desktop (taskbar or menu bar), a window that fills
# it, and pages of the window's size instead of Playwright's 1280x720 viewport, on a screen of the
# same size with no taskbar. Scrollbars are shown, as in a window.
HEADLESS_SCREEN_HELPER = """\
function swHeadlessScreen(args) {
  if (process.env.STEALTHWRIGHT_KEEP_HEADLESS_SCREEN || args.some((a) => a.startsWith("--window-size") || a.startsWith("--screen-info")))
    return [];
  const width = 1920, height = 1080;
  const top = process.platform === "darwin" ? 25 : process.platform === "linux" ? 32 : 0;
  const bottom = process.platform === "win32" ? 48 : 0;
  const workArea = (top ? ` workAreaTop=${top}` : "") + (bottom ? ` workAreaBottom=${bottom}` : "");
  return [`--screen-info={0,0 ${width}x${height}${workArea}}`, `--window-position=0,${top}`, `--window-size=${width},${height - top - bottom}`];
}
"""

# Headless: --headless makes Chrome say HeadlessChrome/ in every user agent, including the one a
# service worker gets from the browser at its start, out of reach of CDP. The --user-agent switch
# reaches it, but then Chrome fills only the low entropy client hints. So the real user agent and
# client hints of each executable are read once, by a short headless run of it with --dump-dom on a
# probe page, and cached; the browser is then launched with --user-agent, and the driver gives
# pages and workers the full client hints.
HEADLESS_IDENTITY_HELPER = 'function swCleanMetadata(metadata) {\n  for (const key of ["brands", "fullVersionList"]) {\n    const seen = /* @__PURE__ */ new Set();\n    metadata[key] = (metadata[key] || []).map((entry) => entry.brand === "HeadlessChrome" ? { ...entry, brand: "Chromium" } : entry).filter((entry) => !seen.has(entry.brand) && seen.add(entry.brand));\n  }\n  return metadata;\n}\nvar SW_PROBE_PAGE = \'<!DOCTYPE html><title>probe</title><body><script>navigator.userAgentData.getHighEntropyValues(["architecture", "bitness", "formFactors", "fullVersionList", "model", "platformVersion", "uaFullVersion", "wow64"]).then((v) => { document.body.textContent = "SWPROBE" + JSON.stringify({ userAgent: navigator.userAgent, metadata: { brands: v.brands, fullVersionList: v.fullVersionList, fullVersion: v.uaFullVersion, platform: v.platform, platformVersion: v.platformVersion, architecture: v.architecture, model: v.model, mobile: v.mobile, bitness: v.bitness, wow64: v.wow64, formFactors: v.formFactors } }) + "SWPROBE"; });</script></body>\';\nfunction swHeadlessIdentity(executable, args, noSandbox) {\n  if (process.env.STEALTHWRIGHT_KEEP_HEADLESS_USER_AGENT || args.some((a) => a.startsWith("--user-agent")))\n    return null;\n  const fs = require("fs"), path = require("path"), os = require("os"), url = require("url"), crypto = require("crypto"), childProcess = require("child_process");\n  let stat;\n  try {\n    stat = fs.statSync(executable);\n  } catch {\n    return null;\n  }\n  const key = crypto.createHash("sha1").update([executable, stat.size, stat.mtimeMs, os.release(), os.arch()].join("|")).digest("hex").slice(0, 20);\n  const cacheFile = path.join(os.tmpdir(), "stealthwright", `identity-${key}.json`);\n  try {\n    const cached = JSON.parse(fs.readFileSync(cacheFile, "utf8"));\n    if (cached.userAgent && cached.metadata)\n      return { ...cached, cacheFile };\n  } catch {\n  }\n  const work = fs.mkdtempSync(path.join(os.tmpdir(), "stealthwright-probe-"));\n  try {\n    const page = path.join(work, "probe.html");\n    fs.writeFileSync(page, SW_PROBE_PAGE);\n    const probeArgs = ["--headless", `--user-data-dir=${path.join(work, "profile")}`, "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-sync", "--virtual-time-budget=5000"];\n    if (noSandbox)\n      probeArgs.push("--no-sandbox");\n    probeArgs.push("--dump-dom", url.pathToFileURL(page).href);\n    const result = childProcess.spawnSync(executable, probeArgs, { encoding: "utf8", timeout: 30000, windowsHide: true, maxBuffer: 1 << 24 });\n    const match = /SWPROBE([\\s\\S]*?)SWPROBE/.exec(result.stdout || "");\n    if (!match)\n      return null;\n    const probe = JSON.parse(match[1].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, \'"\').replace(/&amp;/g, "&"));\n    const userAgent = probe.userAgent.replace(/HeadlessChrome\\/(\\d+)[\\d.]*/, "Chrome/$1.0.0.0");\n    if (userAgent === probe.userAgent || !probe.metadata?.brands?.length)\n      return null;\n    const identity = { userAgent, metadata: swCleanMetadata(probe.metadata) };\n    try {\n      fs.mkdirSync(path.dirname(cacheFile), { recursive: true });\n      fs.writeFileSync(cacheFile, JSON.stringify(identity));\n    } catch {\n    }\n    return { ...identity, cacheFile };\n  } catch {\n    return null;\n  } finally {\n    try {\n      fs.rmSync(work, { recursive: true, force: true, maxRetries: 3 });\n    } catch {\n    }\n  }\n}\nfunction swIsInstalled(name) {\n  try {\n    const executable = registry.findExecutable(name)?.executablePath();\n    return !!executable && require("fs").existsSync(executable);\n  } catch {\n    return false;\n  }\n}\n'

# stealthwright.fingerprint passes its settings to the driver as --stealthwright-<name>=<value>
# arguments (core count, timezone): read from the launch options, and taken out of the browser's
# command line before the launch.
SETTINGS_PREPARE = """\
        if (this._name === "chromium") {
          for (let i = browserArguments.length - 1; i >= 0; i--) {
            if (/^--stealthwright-[a-z-]+=/.test(browserArguments[i]))
              browserArguments.splice(i, 1);
          }
        }
"""

HEADLESS_PREPARE = SETTINGS_PREPARE + '        if (this._name === "chromium" && options.headless && !ignoreAllDefaultArgs) {\n          const swIdentity = swHeadlessIdentity(executable, args, options.chromiumSandbox !== true);\n          if (swIdentity) {\n            options.__swIdentity = swIdentity;\n            browserArguments.unshift(`--user-agent=${swIdentity.userAgent}`);\n          }\n        }\n        return { executable, browserArguments, userDataDir, artifactsDir, tempDirectories };\n'

HEADLESS_CONNECT = '        browser._isEdge = version3.product.startsWith("Edg/");\n        browser._swHardwareConcurrency = +swLaunchSetting(options.originalLaunchOptions, "hardware-concurrency") || void 0;\n        const swIdentity = options.originalLaunchOptions?.__swIdentity;\n        if (swIdentity && version3.userAgent === swIdentity.userAgent) {\n          browser.options.headful = false;\n          browser._swUserAgent = swIdentity.userAgent;\n          browser._swUserAgentMetadata = swIdentity.metadata;\n          if (swIdentity.metadata.fullVersion && swIdentity.metadata.fullVersion !== browser._version && swIdentity.cacheFile)\n            require("fs").rmSync(swIdentity.cacheFile, { force: true });\n        } else if (!browser.options.headful && version3.userAgent.includes("HeadlessChrome/") && !process.env.STEALTHWRIGHT_KEEP_HEADLESS_USER_AGENT) {\n'

HEADLESS_ARGUMENTS = """\
          chromeArguments.push("--headless");
          chromeArguments.push(
            "--mute-audio",
            "--blink-settings=primaryHoverType=2,availableHoverTypes=2,primaryPointerType=4,availablePointerTypes=4"
          );
          chromeArguments.push(...swHeadlessScreen(args));
"""

BLINK_FEATURES_MERGE = """\
        chromeArguments.push(...args);
        const swDisabledBlinkFeatures = /* @__PURE__ */ new Set(["AutomationControlled"]);
        const swArguments = [];
        for (const argument of chromeArguments) {
          if (argument.startsWith("--disable-blink-features=")) {
            for (const feature of argument.slice("--disable-blink-features=".length).split(","))
              if (feature)
                swDisabledBlinkFeatures.add(feature);
          } else {
            swArguments.push(argument);
          }
        }
        swArguments.push("--disable-blink-features=" + [...swDisabledBlinkFeatures].join(","));
        return swArguments;
      }
      async waitForReadyState("""


def js_string(text: str) -> str:
    """Text as it is written inside a single-quoted JS string of the bundle (generated sources)."""
    assert "'" not in text and "\\" not in text
    return text.replace("\n", "\\n")


def driver_patches(binding_name: str, controller_name: str) -> list[Patch]:
    patches: list[Patch] = []

    # Launch switches: the ones that only an automated Chromium has.
    # --disable-ipc-flooding-protection: a page sees that more than 200 history.replaceState() calls
    # in 10 seconds all go through.
    for switch in ("--disable-component-update", "--disable-default-apps", "--disable-extensions", "--disable-popup-blocking",
                   "--disable-ipc-flooding-protection"):
        patches.append(Patch(f"switch {switch}", CHROMIUM_SWITCHES, f'      "{switch}",\n', ""))
    # Chromium features that a real Chrome keeps: with MediaRouter off (Presentation / Remote
    # Playback APIs without a backend), Fingerprint classifies the browser as chromium_automation;
    # with ThirdPartyStoragePartitioning off, an iframe of this site nested in another site reads
    # the first-party storage.
    for feature in ("MediaRouter", "ThirdPartyStoragePartitioning"):
        patches.append(Patch(f"feature {feature}", CHROMIUM_SWITCHES, f'      "{feature}",\n', ""))
    patches.append(Patch(
        "disable AutomationControlled",
        CHROMIUM,
        "        chromeArguments.push(...args);\n        return chromeArguments;\n      }\n      async waitForReadyState(",
        BLINK_FEATURES_MERGE,
    ))

    patches += [
        Patch("headless screen helper", CR_BROWSER, "function shouldProxyLoopback(bypass) {",
              HEADLESS_SCREEN_HELPER + HEADLESS_IDENTITY_HELPER + "function shouldProxyLoopback(bypass) {"),
        Patch("headless user agent switch", BROWSER_TYPE,
              "        return { executable, browserArguments, userDataDir, artifactsDir, tempDirectories };\n", HEADLESS_PREPARE),
        # Without a channel nor an executable: the installed Google Chrome. Playwright's Chromium has no
        # "Google Chrome" brand in its client hints (rebrowser-bot-detector: "Chrome for Testing"),
        # and giving it that brand would be a lie that Widevine (missing from Chromium) gives away.
        Patch(
            "default to installed chrome (options)",
            BROWSER_TYPE,
            "        let { headless = true, downloadsPath, proxy } = options;\n",
            "        let { headless = true, downloadsPath, proxy, channel } = options;\n"
            '        if (this._name === "chromium" && !channel && !options.executablePath && !process.env.STEALTHWRIGHT_BUNDLED_CHROMIUM && swIsInstalled("chrome"))\n'
            '          channel = "chrome";\n',
        ),
        Patch(
            "default to installed chrome (result)",
            BROWSER_TYPE,
            "        return { ...options, headless, downloadsPath, proxy };\n",
            "        return { ...options, headless, downloadsPath, proxy, channel };\n",
        ),
        # Headless without a channel: the full Chromium (new headless, with a window frame) rather
        # than chromium-headless-shell, when it is installed.
        Patch(
            "headless full chromium",
            CHROMIUM,
            '        return options.headless ? "chromium-headless-shell" : "chromium";\n',
            '        return options.headless && (process.env.STEALTHWRIGHT_HEADLESS_SHELL || !swIsInstalled("chromium")) ? "chromium-headless-shell" : "chromium";\n',
        ),
        # Screenshots without an emulated viewport leave the scrollbars out.
        Patch(
            "screenshots without scrollbars",
            SCREENSHOTTER,
            "() => ({ width: window.innerWidth, height: window.innerHeight })",
            "() => window.visualViewport ? { width: Math.floor(window.visualViewport.width), height: Math.floor(window.visualViewport.height) } : { width: window.innerWidth, height: window.innerHeight }",
        ),
        Patch(
            "headless screen and scrollbars",
            CHROMIUM,
            '          chromeArguments.push("--headless");\n          chromeArguments.push(\n            "--hide-scrollbars",\n            "--mute-audio",\n'
            '            "--blink-settings=primaryHoverType=2,availableHoverTypes=2,primaryPointerType=4,availablePointerTypes=4"\n          );\n',
            HEADLESS_ARGUMENTS,
        ),
        Patch(
            "headless default viewport",
            BROWSER_CONTEXT,
            "  if (!options.viewport && !options.noDefaultViewport)\n    options.viewport = { width: 1280, height: 720 };\n",
            "  if (!options.viewport && !options.noDefaultViewport) {\n"
            '    if (browserOptions.name === "chromium" && !browserOptions.headful && options.deviceScaleFactor === void 0 && !options.isMobile && !process.env.STEALTHWRIGHT_KEEP_HEADLESS_SCREEN)\n'
            "      options.noDefaultViewport = true;\n"
            "    else\n"
            "      options.viewport = { width: 1280, height: 720 };\n"
            "  }\n",
        ),
        # The timezone of stealthwright.fingerprint, for the contexts without timezone_id.
        Patch(
            "fingerprint timezone",
            BROWSER_CONTEXT,
            "  if (options.proxy)\n    options.proxy = normalizeProxySettings(options.proxy);\n",
            '  if (browserOptions.name === "chromium" && !options.timezoneId && swLaunchSetting(browserOptions.originalLaunchOptions, "timezone"))\n'
            '    options.timezoneId = swLaunchSetting(browserOptions.originalLaunchOptions, "timezone");\n'
            "  if (options.proxy)\n    options.proxy = normalizeProxySettings(options.proxy);\n",
        ),
        # Shared workers: Playwright lets them go; they get the overrides of the pages first.
        Patch(
            "shared worker overrides",
            CR_BROWSER,
            "          context.emit(CRBrowserContext.CREvents.ServiceWorker, serviceWorker);\n          return;\n        }\n"
            "        session.detach().catch(() => {\n        });\n",
            "          context.emit(CRBrowserContext.CREvents.ServiceWorker, serviceWorker);\n          return;\n        }\n"
            '        if (targetInfo.type === "shared_worker" && swEmulateSharedWorker(session, context, this))\n          return;\n'
            "        session.detach().catch(() => {\n        });\n",
        ),
    ]

    # Worker contexts are found without Runtime.enable.
    patches.append(Patch(
        "worker context helper",
        CR_EXECUTION_CONTEXT,
        "var CRExecutionContext;\nvar init_crExecutionContext = __esm({",
        WORKER_CONTEXT_HELPER + "var CRExecutionContext;\nvar init_crExecutionContext = __esm({",
    ))

    # Pages: no Runtime.enable, the contexts of each new document are created by the driver.
    patches += [
        Patch("page Runtime.enable", CR_PAGE, '          this._client.send("Runtime.enable", {}),\n', ""),
        Patch(
            "destroy contexts on navigation",
            CR_PAGE,
            "        const frame = this._page.frameManager.frame(framePayload.id);\n        frame._failInflightRequests(",
            "        const frame = this._page.frameManager.frame(framePayload.id);\n"
            "        this._destroyExecutionContextsForFrame(frame);\n"
            "        frame._failInflightRequests(",
        ),
        Patch(
            "create contexts on navigation",
            CR_PAGE,
            "        if (!initial)\n          this._firstNonInitialNavigationCommittedFulfill();\n      }\n      _onFrameRequestedNavigation(",
            "        if (!initial)\n          this._firstNonInitialNavigationCommittedFulfill();\n"
            "        void this._swCreateContexts(frame);\n"
            "      }\n      _onFrameRequestedNavigation(",
        ),
        Patch(
            "forget contexts of detached frames",
            CR_PAGE,
            "        this._page.frameManager.frameDetached(frameId);\n      }\n      _onExecutionContextCreated(contextPayload) {",
            "        const swDetachedFrame = this._page.frameManager.frame(frameId);\n"
            "        if (swDetachedFrame)\n"
            "          this._destroyExecutionContextsForFrame(swDetachedFrame);\n"
            "        this._page.frameManager.frameDetached(frameId);\n      }\n"
            + CREATE_CONTEXTS_METHOD
            + "      _onExecutionContextCreated(contextPayload) {",
        ),
        Patch(
            "binding per main world",
            CR_PAGE,
            '      async exposePlaywrightBinding() {\n        await this._client.send("Runtime.addBinding", { name: PageBinding.kBindingName });\n      }',
            "      async exposePlaywrightBinding() {\n"
            '        const mainContextIds = [...this._contextIdToContext].filter(([, context]) => context.world === "main").map(([contextId]) => contextId);\n'
            "        await Promise.all(mainContextIds.map((executionContextId) => this._swAddBinding(executionContextId)));\n"
            "      }",
        ),
        # Dedicated workers.
        Patch(
            "worker context event",
            CR_PAGE,
            '        session.once("Runtime.executionContextCreated", async (event2) => {\n'
            "          worker.createExecutionContext(new CRExecutionContext(session, event2.context));\n"
            "        });\n",
            "",
        ),
        Patch("worker Runtime.enable", CR_PAGE, '        void session._sendMayFail("Runtime.enable");\n', ""),
        Patch(
            "worker context discovery",
            CR_PAGE,
            '        void session._sendMayFail("Runtime.runIfWaitingForDebugger");\n',
            "        if (!this._swWorkerEventDomains)\n"
            "          this._swWorkerEventDomains = /* @__PURE__ */ new Map();\n"
            "        const swDomains = new SwEventDomains(\n"
            "          session,\n"
            "          (message) => this._page.addConsoleMessage(worker, message.type, message.args || [], message.location, message.args ? void 0 : message.text, message.timestamp || Date.now()),\n"
            "          (pageError) => this._page.addPageError(pageError.error, pageError.location),\n"
            '          (payload, session2) => new ExecutionContext(worker, new CRExecutionContext(session2, payload), "worker")\n'
            "        );\n"
            "        this._swWorkerEventDomains.set(session, swDomains);\n"
            '        void swDomains.update(swWantsEvent(this._page, "console"), swWantsEvent(this._page, "pageError"));\n'
            '        void session._sendMayFail("Runtime.runIfWaitingForDebugger");\n'
            "        void swDiscoverWorkerContext(session).then((delegate) => delegate && worker.createExecutionContext(delegate));\n",
        ),
        # Service workers.
        Patch(
            "service worker context event",
            CR_SERVICE_WORKER,
            '        session.on("Runtime.executionContextCreated", (event) => {\n'
            "          this.createExecutionContext(new CRExecutionContext(session, event.context));\n"
            "          if (this.browserContext._browser.majorVersion() < 143)\n"
            "            this.workerScriptLoaded();\n"
            "        });\n",
            "",
        ),
        Patch(
            "service worker Runtime.enable",
            CR_SERVICE_WORKER,
            '        session.send("Runtime.enable", {}).catch((e) => {\n        });\n',
            "",
        ),
        Patch(
            "service worker context discovery",
            CR_SERVICE_WORKER,
            '        session.send("Runtime.runIfWaitingForDebugger").catch((e) => {\n        });\n',
            '        this._swEventDomains = new SwEventDomains(\n'
            '          session,\n'
            '          (message) => {\n'
            '            if (!process.env.PLAYWRIGHT_DISABLE_SERVICE_WORKER_CONSOLE)\n'
            '              this.browserContext.emit(BrowserContext.Events.Console, new ConsoleMessage(null, this, message.type, message.args ? void 0 : message.text, message.args || [], message.location, message.timestamp || Date.now()));\n'
            '          },\n'
            '          (pageError) => this.browserContext.emit(BrowserContext.Events.PageError, pageError, null),\n'
            '          (payload, session2) => new ExecutionContext(this, new CRExecutionContext(session2, payload), "worker")\n'
            '        );\n'
            '        void this._swUpdateEventDomains();\n'
            '        session.send("Runtime.runIfWaitingForDebugger").catch((e) => {\n        });\n'
            "        void swDiscoverWorkerContext(session).then((delegate) => {\n"
            "          if (!delegate)\n"
            "            return;\n"
            "          this.createExecutionContext(delegate);\n"
            "          if (this.browserContext._browser.majorVersion() < 143)\n"
            "            this.workerScriptLoaded();\n"
            "        });\n",
        ),
    ]

    # Console messages and page errors: Console / Debugger domains, while a client listens.
    patches += [
        Patch(
            "event domains of a service worker",
            CR_SERVICE_WORKER,
            "      didClose() {\n",
            "      _swUpdateEventDomains() {\n"
            '        return this._swEventDomains?.update(swContextWants(this.browserContext, "console"), swContextWants(this.browserContext, "pageError"));\n'
            "      }\n"
            "      didClose() {\n",
        ),
        # A service worker's errors go to context.on("weberror"), with no page.
        Patch(
            "protocol page error without a page",
            VALIDATOR,
            '    scheme.BrowserContextPageErrorEvent = tObject({\n      error: tType("SerializedError"),\n      page: tChannel(["Page"]),\n',
            '    scheme.BrowserContextPageErrorEvent = tObject({\n      error: tType("SerializedError"),\n      page: tOptional(tChannel(["Page"])),\n',
        ),
        Patch(
            "page error without a page (dispatcher)",
            CONTEXT_DISPATCHER,
            "            error: serializeError(pageError.error),\n            page: PageDispatcher.from(this, page),\n",
            "            error: serializeError(pageError.error),\n            page: PageDispatcher.fromNullable(this, page),\n",
        ),
        Patch(
            "page error without a page (tracing)",
            TRACING,
            "          pageId: page.guid\n        };\n        this._appendTraceEvent(event);\n      }\n      _temporarilyDisableThrottling(",
            "          pageId: page?.guid\n        };\n        this._appendTraceEvent(event);\n      }\n      _temporarilyDisableThrottling(",
        ),
        Patch("event domains helper", CR_PAGE, "function calculateUserAgentMetadata(options) {",
              EVENT_DOMAINS_HELPER + USER_AGENT_HELPER + "function calculateUserAgentMetadata(options) {"),
        Patch(
            "event domains on page sessions",
            CR_PAGE,
            '          this._client.send("Log.enable", {}),\n',
            '          this._client.send("Log.enable", {}),\n          this._swUpdateEventDomains(),\n',
        ),
        Patch(
            "event domains of a page",
            CR_PAGE,
            "      async exposePlaywrightBinding() {\n        await this._forAllFrameSessions((frame) => frame.exposePlaywrightBinding());\n      }",
            "      async exposePlaywrightBinding() {\n        await this._forAllFrameSessions((frame) => frame.exposePlaywrightBinding());\n      }\n"
            "      async _swUpdateEventDomains() {\n        await Promise.all([...this._sessions.values()].map((session) => session._swUpdateEventDomains()));\n      }",
        ),
        Patch(
            "protocol pageError subscription (page)",
            VALIDATOR,
            '    scheme.PageUpdateSubscriptionParams = tObject({\n      event: tEnum(["console", ',
            '    scheme.PageUpdateSubscriptionParams = tObject({\n      event: tEnum(["pageError", "console", ',
        ),
        Patch(
            "protocol pageError subscription (context)",
            VALIDATOR,
            '    scheme.BrowserContextUpdateSubscriptionParams = tObject({\n      event: tEnum(["console", ',
            '    scheme.BrowserContextUpdateSubscriptionParams = tObject({\n      event: tEnum(["pageError", "console", ',
        ),
        Patch(
            "page subscriptions switch event domains",
            PAGE_DISPATCHER,
            "          await this._page.setFileChooserInterceptedBy(progress2, params2.enabled, this);\n"
            "        if (params2.enabled)\n          this._subscriptions.add(params2.event);\n        else\n          this._subscriptions.delete(params2.event);\n      }",
            "          await this._page.setFileChooserInterceptedBy(progress2, params2.enabled, this);\n"
            "        if (params2.enabled)\n          this._subscriptions.add(params2.event);\n        else\n          this._subscriptions.delete(params2.event);\n"
            "        await swSetEventInterest(this._page.browserContext, params2.event, this, this._page, params2.enabled);\n      }",
        ),
        Patch(
            "console messages subscribe",
            PAGE_DISPATCHER,
            '        this._subscriptions.add("console");\n        return { messages:',
            '        this._subscriptions.add("console");\n'
            '        await swSetEventInterest(this._page.browserContext, "console", this, this._page, true);\n'
            "        return { messages:",
        ),
        Patch(
            "page errors subscribe",
            PAGE_DISPATCHER,
            "      async pageErrors(params2, progress2) {\n",
            "      async pageErrors(params2, progress2) {\n"
            '        await swSetEventInterest(this._page.browserContext, "pageError", this, this._page, true);\n',
        ),
        Patch(
            "context subscriptions switch event domains",
            CONTEXT_DISPATCHER,
            "        if (params2.enabled)\n          this._subscriptions.add(params2.event);\n        else\n          this._subscriptions.delete(params2.event);\n      }",
            "        if (params2.enabled)\n          this._subscriptions.add(params2.event);\n        else\n          this._subscriptions.delete(params2.event);\n"
            "        await swSetEventInterest(this._context, params2.event, this, null, params2.enabled);\n      }",
        ),
    ]

    # Headless: the user agent says Chrome/, with the client hints of the browser.
    patches += [
        Patch("headless user agent", CR_BROWSER, '        browser._isEdge = version3.product.startsWith("Edg/");\n', HEADLESS_CONNECT + HEADLESS_USER_AGENT_BODY),
        Patch(
            "user agent override (page)",
            CR_PAGE,
            '        await session.send("Emulation.setUserAgentOverride", {\n          userAgent: options.userAgent || "",\n'
            "          acceptLanguage: options.locale,\n          userAgentMetadata: calculateUserAgentMetadata(options)\n        });",
            '        swHardwareConcurrencyOverride(session, this._crPage._browserContext._browser);\n'
            '        await session.send("Emulation.setUserAgentOverride", swUserAgentOverride(options, this._crPage._browserContext._browser));',
        ),
        Patch(
            "user agent override on new pages",
            CR_PAGE,
            "          if (options.userAgent || options.locale)\n            promises2.push(this._updateUserAgent());",
            "          if (options.userAgent || options.locale || swEmulatesIdentity(this._crPage._browserContext._browser))\n            promises2.push(this._updateUserAgent());",
        ),
        Patch(
            "user agent override on workers",
            CR_PAGE,
            "        if (options.userAgent || options.locale)\n          this._updateUserAgent(session)",
            "        if (options.userAgent || options.locale || swEmulatesIdentity(this._crPage._browserContext._browser))\n          this._updateUserAgent(session)",
        ),
        Patch(
            "user agent override (service worker)",
            CR_SERVICE_WORKER,
            '        await this._session.send("Emulation.setUserAgentOverride", {\n          userAgent: options.userAgent || "",\n'
            "          acceptLanguage: options.locale,\n          userAgentMetadata: calculateUserAgentMetadata(options)\n        }).catch(() => {",
            '        swHardwareConcurrencyOverride(this._session, this.browserContext._browser);\n'
            '        await this._session.send("Emulation.setUserAgentOverride", swUserAgentOverride(options, this.browserContext._browser)).catch(() => {',
        ),
        Patch(
            "user agent override on service workers",
            CR_SERVICE_WORKER,
            '        session.on("Inspector.targetCrashed", () => this.destroyExecutionContext("Service worker restarted"));\n',
            '        session.on("Inspector.targetCrashed", () => this.destroyExecutionContext("Service worker restarted"));\n'
            "        if (swEmulatesIdentity(this.browserContext._browser) && !(this._networkManager && this._isNetworkInspectionEnabled()))\n"
            "          void this.updateUserAgent();\n",
        ),
    ]

    # Exposed functions can be called from the start of a document: until the driver has added
    # the binding to the new main world, the calls wait in the page and are sent when it has.
    # The binding function that Runtime.addBinding puts on the global object (native, no name) is
    # taken by the controller and the global deleted.
    patches += [
        Patch(
            "queue binding calls",
            BINDINGS_CONTROLLER_SOURCE,
            js_string("    const payload = { name: bindingName, seq, serializedArgs };\n"
                      "    this._global[this._globalBindingName](JSON.stringify(payload));\n"
                      "    return promise;\n  }\n"),
            js_string("    const payload = { name: bindingName, seq, serializedArgs };\n"
                      "    this.swCaptureBinding();\n"
                      "    if (this._swBinding && !this._swPending?.length)\n"
                      "      this._swBinding(JSON.stringify(payload));\n"
                      "    else\n"
                      "      (this._swPending || (this._swPending = [])).push(JSON.stringify(payload));\n"
                      "    return promise;\n  }\n"
                      "  swCaptureBinding() {\n"
                      "    const binding = this._global[this._globalBindingName];\n"
                      "    if (typeof binding !== \"function\")\n"
                      "      return;\n"
                      "    this._swBinding = binding;\n"
                      "    try {\n"
                      "      delete this._global[this._globalBindingName];\n"
                      "    } catch {\n"
                      "    }\n"
                      "  }\n"
                      "  swFlushPending() {\n"
                      "    this.swCaptureBinding();\n"
                      "    if (!this._swBinding)\n"
                      "      return;\n"
                      "    const pending = this._swPending || [];\n"
                      "    this._swPending = [];\n"
                      "    for (const payload of pending)\n"
                      "      this._swBinding(payload);\n"
                      "  }\n"),
        ),
        Patch(
            "capture binding on creation",
            BINDINGS_CONTROLLER_SOURCE,
            js_string("    this._global = global;\n    this._globalBindingName = globalBindingName;\n  }\n"),
            js_string("    this._global = global;\n    this._globalBindingName = globalBindingName;\n    this.swCaptureBinding();\n  }\n"),
        ),
    ]

    # Globals of exposed bindings get names of this build instead of the well-known ones.
    patches += [
        Patch("binding controller name", None, "__playwright__binding__controller__", controller_name, None),
        Patch("binding name", None, "__playwright__binding__", binding_name, None),
    ]

    # isolatedContext: evaluations of the client run in the isolated (utility) world on request.
    patches += [
        Patch(
            "protocol isolatedContext (evaluate)",
            VALIDATOR,
            '    scheme.FrameEvaluateExpressionParams = tObject({\n      expression: tString,\n      arg: tType("SerializedArgument")\n    }, {\n      isFunction: tBoolean\n    });',
            '    scheme.FrameEvaluateExpressionParams = tObject({\n      expression: tString,\n      arg: tType("SerializedArgument")\n    }, {\n      isFunction: tBoolean,\n      isolatedContext: tBoolean\n    });',
        ),
        Patch(
            "protocol isolatedContext (evaluate handle)",
            VALIDATOR,
            '    scheme.FrameEvaluateExpressionHandleParams = tObject({\n      expression: tString,\n      arg: tType("SerializedArgument")\n    }, {\n      isFunction: tBoolean\n    });',
            '    scheme.FrameEvaluateExpressionHandleParams = tObject({\n      expression: tString,\n      arg: tType("SerializedArgument")\n    }, {\n      isFunction: tBoolean,\n      isolatedContext: tBoolean\n    });',
        ),
        Patch(
            "protocol isolatedContext (wait for function)",
            VALIDATOR,
            "      selector: tString,\n      strict: tBoolean\n    });\n    scheme.FrameWaitForFunctionResult",
            "      selector: tString,\n      strict: tBoolean,\n      isolatedContext: tBoolean\n    });\n    scheme.FrameWaitForFunctionResult",
        ),
        Patch(
            "dispatch isolatedContext (evaluate)",
            FRAME_DISPATCHER,
            "params2.expression, { isFunction: params2.isFunction }, parseArgument(params2.arg))",
            'params2.expression, { isFunction: params2.isFunction, world: params2.isolatedContext ? "utility" : "main" }, parseArgument(params2.arg))',
            2,
        ),
        Patch(
            "dispatch isolatedContext (wait for function)",
            FRAME_DISPATCHER,
            "params2.isFunction, parseArgument(params2.arg), params2);",
            'params2.isFunction, parseArgument(params2.arg), params2, params2.isolatedContext ? "utility" : "main");',
        ),
    ]
    return patches


def patch_bundle(bundle: str) -> tuple[str, PatchReport]:
    report = PatchReport(binding_name=_random_identifier(), controller_name=_random_identifier())
    for patch in driver_patches(report.binding_name, report.controller_name):
        bundle = apply_patch(bundle, patch)
        report.applied.append(patch.name)
    for leak in ("__playwright__binding__",):
        if leak in bundle:
            raise PatchError(f"'{leak}' is still in the patched bundle")
    return bundle, report
