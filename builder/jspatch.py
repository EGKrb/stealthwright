"""Patches of the Playwright driver (playwright-core's lib/coreBundle.js).

The bundle is not minified: every module starts with a `// <path>` comment, so each patch is
scoped to one module and its anchor has to occur there exactly as many times as expected.
A patch that does not find its anchor stops the build: a Playwright release that moved the
code is reported, never half patched.
"""

from __future__ import annotations

import json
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
FRAMES = "packages/playwright-core/src/server/frames.ts"
FIREFOX = "packages/playwright-core/src/server/firefox/firefox.ts"
FF_PAGE = "packages/playwright-core/src/server/firefox/ffPage.ts"
FF_BROWSER = "packages/playwright-core/src/server/firefox/ffBrowser.ts"
WK_PAGE = "packages/playwright-core/src/server/webkit/wkPage.ts"
WK_WORKERS = "packages/playwright-core/src/server/webkit/wkWorkers.ts"
WEBKIT = "packages/playwright-core/src/server/webkit/webkit.ts"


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
    ...context._swUpdateContextEventDomains ? [context._swUpdateContextEventDomains().catch(() => {
    })] : [],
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

# Linux: Chrome takes its display language (Intl, number formats) from LANGUAGE, LC_ALL or LANG and
# leaves --lang aside, which only Windows reads. With --lang (stealthwright.fingerprint), and no
# LANGUAGE in the env option, the browser gets LANGUAGE.
LINUX_LANGUAGE_HELPER = """\
function swLinuxLanguage(env, args, options, name) {
  if (name !== "chromium" || process.platform !== "linux" || options.env?.some?.(({ name: key }) => key === "LANGUAGE"))
    return env;
  const lang = [...args].reverse().find((arg) => arg.startsWith("--lang="));
  return lang ? { ...env, LANGUAGE: lang.slice("--lang=".length).replace(/-/g, "_") } : env;
}
"""

# WebRTC sends its UDP outside the proxy: through a STUN server, any page learns the address of the machine
# (measured 2026-12-15, Chrome 158 and Firefox 162 with a proxy: a srflx candidate with the address of the
# box). Chromium: the webrtc.ip_handling_policy preference of the profile, read by the contexts too (the
# --force-webrtc-ip-handling-policy switch is not); disable_non_proxied_udp leaves WebRTC no candidate,
# with or without proxy. A profile that has its own value keeps it. Firefox: proxy_only_if_behind_proxy,
# only when the context or the browser has a proxy. STEALTHWRIGHT_ALLOW_WEBRTC_UDP=1 leaves both as they are.
WEBRTC_HELPER = """\
function swWebRtcPolicy(name, options, userDataDir) {
  if (process.env.STEALTHWRIGHT_ALLOW_WEBRTC_UDP)
    return;
  if (name === "firefox") {
    options.firefoxUserPrefs = { "media.peerconnection.ice.proxy_only_if_behind_proxy": true, ...options.firefoxUserPrefs };
  } else if (name === "chromium") {
    const fs = require("fs"), path = require("path"), file = path.join(userDataDir, "Default", "Preferences");
    let preferences = {};
    try {
      preferences = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch (error) {
      if (error.code !== "ENOENT")
        return;
    }
    if (!preferences || typeof preferences !== "object" || preferences.webrtc?.ip_handling_policy)
      return;
    preferences.webrtc = { ...preferences.webrtc, ip_handling_policy: "disable_non_proxied_udp" };
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(preferences));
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


# Firefox: Juggler, Playwright's automation server, is JavaScript in the omni.ja archive of the
# browser. Patched here (the anchors are checked when the browser is launched):
# - navigator.webdriver: the C++ getter of Playwright's Firefox always says true. Each new window
#   of a page gets a getter that calls the original one (same receiver checks, same errors) and
#   says false; exported from the privileged scope, it looks native (name, toString, length).
# - Console: Juggler listens to every console call of the pages (and of their workers) and sends
#   each one to the parent process with remote objects for its arguments, which makes console.log
#   about seven times slower, relative to plain JavaScript work. The listener is switched on only
#   while a client listens to the event, per page (Page.swSetConsoleEnabled) and per context
#   (Browser.swSetConsoleEnabled, which pages created later read at their start). While it is on,
#   messages are sent in batches, and with their text only, as with Chromium (no code of the page
#   is called for it); STEALTHWRIGHT_CONSOLE_ARGS=1 gives them their arguments.
# - Preferences: playwright.cfg, read by the browser at its start, turns off what a page can see
#   (FIREFOX_DROPPED_PREFS): the rate limit of navigations (all of 400 history.replaceState() calls
#   in a row go through, where Firefox ignores those past 200 in 10 seconds; rebrowser-bot-detector:
#   ipcFloodingProtection), the popup blocker (window.open without a click opens a window;
#   Playwright's evaluate is a user gesture, so it still opens them) and the lock of the screen
#   orientation (a fullscreen page of Windows locks it, where Firefox says NotSupportedError).
#   Without these lines, they are Firefox's own defaults.
# The shared install of the browser is left as it is: the driver launches a copy of it, made once
# next to it of hard links (the same files, no disk space), but for the patched omni.ja and
# playwright.cfg.
FIREFOX_DROPPED_PREFS = [
    "dom.navigation.navigationRateLimit.count",
    "dom.disable_open_during_load",
    "dom.screenorientation.allow-lock",
]
JUGGLER_PATCHES: list[tuple[str, str, str]] = [
    ("chrome/juggler/content/content/FrameTree.js",
     "const helper = new Helper();\n",
     "const helper = new Helper();\nconst swPatchedWindows = new WeakSet();\n"),
    ("chrome/juggler/content/content/FrameTree.js",
     "  _onDOMWindowCreated(window) {\n",
     "  _swHideWebdriver(window) {\n"
     "    try {\n"
     "      const key = window.Navigator?.prototype;\n"
     "      if (!key || swPatchedWindows.has(key))\n"
     "        return;\n"
     "      swPatchedWindows.add(key);\n"
     "      const prototype = window.wrappedJSObject.Navigator.prototype;\n"
     "      const descriptor = Object.getOwnPropertyDescriptor(prototype, 'webdriver');\n"
     "      if (!descriptor || typeof descriptor.get !== 'function')\n"
     "        return;\n"
     "      const original = descriptor.get;\n"
     "      const getter = Cu.exportFunction({ get webdriver() { original.call(this); return false; } }.__lookupGetter__('webdriver'), window);\n"
     "      Object.defineProperty(prototype, 'webdriver', { get: getter, set: undefined, enumerable: descriptor.enumerable, configurable: descriptor.configurable });\n"
     "    } catch (e) {\n"
     "    }\n"
     "  }\n\n"
     "  _onDOMWindowCreated(window) {\n"
     "    this._swHideWebdriver(window);\n"),
    ("chrome/juggler/content/content/FrameTree.js",
     "    const frame = new Frame(this, this._runtime, browsingContext, parentFrame);\n",
     "    const frame = new Frame(this, this._runtime, browsingContext, parentFrame);\n"
     "    if (browsingContext.docShell?.domWindow)\n"
     "      this._swHideWebdriver(browsingContext.docShell.domWindow);\n"),
    ("chrome/juggler/content/content/FrameTree.js",
     "  setJavaScriptDisabled(javaScriptDisabled) {\n",
     "  swSetConsoleEnabled(enabled) {\n"
     "    this._swConsole = enabled;\n"
     "    this._runtime.swSetConsoleEnabled(enabled);\n"
     "    for (const worker of this._workers.values())\n"
     "      worker.channel().connect('runtime').emit('swSetConsoleEnabled', enabled);\n"
     "  }\n\n"
     "  setJavaScriptDisabled(javaScriptDisabled) {\n"),
    ("chrome/juggler/content/content/FrameTree.js",
     "    this._workers.set(workerDebugger, worker);\n",
     "    this._workers.set(workerDebugger, worker);\n"
     "    if (this._swConsole)\n"
     "      worker.channel().connect('runtime').emit('swSetConsoleEnabled', this._swConsole);\n"),
    ("chrome/juggler/content/content/Runtime.js",
     "    this._eventListeners = [];\n"
     "    if (isWorker) {\n"
     "      this._registerWorkerConsoleHandler();\n"
     "    } else {\n"
     "      this._registerConsoleServiceListener(Services);\n"
     "      this._registerConsoleAPIListener(Services);\n"
     "    }\n",
     "    this._eventListeners = [];\n"
     "    this._swIsWorker = isWorker;\n"
     "    this._swConsole = null;\n"
     "    if (!isWorker)\n"
     "      this._registerConsoleServiceListener(Services);\n"),
    ("chrome/juggler/content/content/Runtime.js",
     "  _registerConsoleServiceListener(Services) {\n",
     "  swSetConsoleEnabled(enabled) {\n"
     "    this._swConsoleArgs = enabled === 'args';\n"
     "    if (!!this._swConsole === !!enabled)\n"
     "      return;\n"
     "    if (enabled) {\n"
     "      const start = this._eventListeners.length;\n"
     "      if (this._swIsWorker)\n"
     "        this._registerWorkerConsoleHandler();\n"
     "      else\n"
     "        this._registerConsoleAPIListener(Services);\n"
     "      this._swConsole = this._eventListeners.splice(start);\n"
     "    } else {\n"
     "      for (const tearDown of this._swConsole)\n"
     "        tearDown.call(null);\n"
     "      this._swConsole = null;\n"
     "    }\n"
     "  }\n\n"
     "  _registerConsoleServiceListener(Services) {\n"),
    ("chrome/juggler/content/content/Runtime.js",
     "    const args = message.arguments.map(arg => executionContext.rawValueToRemoteObject(arg));\n"
     "    emitEvent(this.events.onConsoleMessage, {\n"
     "      args,\n",
     "    const args = this._swConsoleArgs ? message.arguments.map(arg => executionContext.rawValueToRemoteObject(arg)) : [];\n"
     "    const swText = this._swConsoleArgs ? undefined : message.arguments.map(arg => swConsoleText(executionContext, arg)).join(' ');\n"
     "    emitEvent(this.events.onConsoleMessage, {\n"
     "      args,\n"
     "      ...(swText === undefined ? {} : { swText }),\n"),
    ("chrome/juggler/content/content/Runtime.js",
     "class Runtime {\n",
     "// The text of a console message, without calling code of the page: primitives as they are,\n"
     "// objects as [object <class>].\n"
     "function swConsoleText(executionContext, value) {\n"
     "  if (value === null)\n"
     "    return 'null';\n"
     "  switch (typeof value) {\n"
     "    case 'string':\n"
     "      return value;\n"
     "    case 'bigint':\n"
     "      return String(value) + 'n';\n"
     "    case 'number':\n"
     "      return Object.is(value, -0) ? '0' : String(value);\n"
     "    case 'object':\n"
     "    case 'function':\n"
     "      return '[object ' + executionContext._debuggee.makeDebuggeeValue(value).class + ']';\n"
     "    default:\n"
     "      return String(value);\n"
     "  }\n"
     "}\n\n"
     "class Runtime {\n"),
    ("chrome/juggler/content/content/Runtime.js",
     "  dispose() {\n    for (const tearDown of this._eventListeners)\n",
     "  dispose() {\n    this.swSetConsoleEnabled(false);\n    for (const tearDown of this._eventListeners)\n"),
    ("chrome/juggler/content/content/WorkerMain.js",
     "        disposeObject: this._runtime.disposeObject.bind(this._runtime),\n",
     "        disposeObject: this._runtime.disposeObject.bind(this._runtime),\n"
     "        swSetConsoleEnabled: enabled => this._runtime.swSetConsoleEnabled(enabled),\n"),
    ("chrome/juggler/content/content/main.js",
     "  const data = { channel: undefined, pageAgent: undefined, frameTree: undefined, };\n",
     "  const data = { channel: undefined, pageAgent: undefined, frameTree: undefined, swConsole: { context: false, page: false } };\n"
     "  const swConsoleArgs = Services.env.get('STEALTHWRIGHT_CONSOLE_ARGS') === '1';\n"
     "  const swApplyConsole = () => data.frameTree.swSetConsoleEnabled((data.swConsole.context || data.swConsole.page) && (swConsoleArgs ? 'args' : 'text'));\n"),
    ("chrome/juggler/content/content/main.js",
     "  const applySetting = {\n",
     "  const applySetting = {\n"
     "    swConsole: (enabled) => {\n"
     "      data.swConsole.context = !!enabled;\n"
     "      swApplyConsole();\n"
     "    },\n\n"),
    ("chrome/juggler/content/content/main.js",
     "  data.pageAgent.setInterceptFileChooserDialog(!!pageCrossProcessCookie.interceptFileChooserDialog);\n",
     "  data.pageAgent.setInterceptFileChooserDialog(!!pageCrossProcessCookie.interceptFileChooserDialog);\n"
     "  data.swConsole.page = !!pageCrossProcessCookie.swConsole;\n"
     "  swApplyConsole();\n"),
    ("chrome/juggler/content/content/main.js",
     "    ensurePermissions() {\n",
     "    swSetConsoleEnabled(enabled) {\n"
     "      data.swConsole.page = !!enabled;\n"
     "      swApplyConsole();\n"
     "    },\n\n"
     "    ensurePermissions() {\n"),
    # Each event of a page is a message to the parent process: for console calls, that message is
    # most of their cost. They are queued and sent together at the next task; any other event sends
    # the queue first, so the order of events is kept.
    ("chrome/juggler/content/content/PageAgent.js",
     "    this._browserPage = browserChannel.connect('page');\n",
     "    this._browserPage = browserChannel.connect('page');\n"
     "    {\n"
     "      const connector = this._browserPage, emit = connector.emit, send = connector.send;\n"
     "      let queue = null;\n"
     "      const flush = () => {\n"
     "        if (!queue)\n"
     "          return;\n"
     "        const batch = queue;\n"
     "        queue = null;\n"
     "        emit('runtimeConsoleBatch', batch);\n"
     "      };\n"
     "      connector.emit = (name, ...args) => {\n"
     "        if (name === 'runtimeConsole') {\n"
     "          if (!queue) {\n"
     "            queue = [];\n"
     "            Services.tm.dispatchToMainThread(flush);\n"
     "          }\n"
     "          queue.push(args[0]);\n"
     "          return;\n"
     "        }\n"
     "        flush();\n"
     "        emit(name, ...args);\n"
     "      };\n"
     "      connector.send = (...args) => {\n"
     "        flush();\n"
     "        return send(...args);\n"
     "      };\n"
     "    }\n"),
    ("chrome/juggler/content/protocol/PageHandler.js",
     "        runtimeConsole: params => {\n",
     "        runtimeConsoleBatch(batch) {\n"
     "          for (const params of batch)\n"
     "            this.runtimeConsole(params);\n"
     "        },\n"
     "        runtimeConsole: params => {\n"),
    ("chrome/juggler/content/TargetRegistry.js",
     "    await this._channel.connect('').send('setInterceptFileChooserDialog', enabled).catch(e => {});\n  }\n",
     "    await this._channel.connect('').send('setInterceptFileChooserDialog', enabled).catch(e => {});\n  }\n\n"
     "  async swSetConsoleEnabled(enabled) {\n"
     "    this.crossProcessCookie.swConsole = enabled;\n"
     "    this._updateCrossProcessCookie();\n"
     "    await this._channel.connect('').send('swSetConsoleEnabled', enabled).catch(e => {});\n"
     "  }\n"),
    ("chrome/juggler/content/protocol/PageHandler.js",
     "  async ['Page.setInterceptFileChooserDialog']({ enabled }) {\n",
     "  async ['Page.swSetConsoleEnabled']({ enabled }) {\n"
     "    return await this._pageTarget.swSetConsoleEnabled(enabled);\n"
     "  }\n\n"
     "  async ['Page.setInterceptFileChooserDialog']({ enabled }) {\n"),
    ("chrome/juggler/content/protocol/BrowserHandler.js",
     "  async ['Browser.setJavaScriptDisabled']({browserContextId, javaScriptDisabled}) {\n",
     "  async ['Browser.swSetConsoleEnabled']({browserContextId, enabled}) {\n"
     "    await this._targetRegistry.browserContextForId(browserContextId).applySetting('swConsole', enabled);\n"
     "  }\n\n"
     "  async ['Browser.setJavaScriptDisabled']({browserContextId, javaScriptDisabled}) {\n"),
    ("chrome/juggler/content/protocol/Protocol.js",
     "    'setJavaScriptDisabled': {\n",
     "    'swSetConsoleEnabled': {\n"
     "      params: {\n"
     "        browserContextId: t.Optional(t.String),\n"
     "        enabled: t.Boolean,\n"
     "      }\n"
     "    },\n"
     "    'setJavaScriptDisabled': {\n"),
    ("chrome/juggler/content/protocol/Protocol.js",
     "    'console': {\n      executionContextId: t.String,\n",
     "    'console': {\n      executionContextId: t.String,\n      swText: t.Optional(t.String),\n"),
    ("chrome/juggler/content/protocol/Protocol.js",
     "    'setInterceptFileChooserDialog': {\n",
     "    'swSetConsoleEnabled': {\n"
     "      params: {\n"
     "        enabled: t.Boolean,\n"
     "      },\n"
     "    },\n"
     "    'setInterceptFileChooserDialog': {\n"),
]

# The copy is made at the first launch of each Firefox build (about half a second), in
# stealthwright-<key>/ next to the browser's folder, inside the folder of its revision that
# `playwright install` removes with it. The key covers the patches and the omni.ja they apply to.
FIREFOX_HELPER = r"""
var swJugglerPatches = JUGGLER_PATCHES_JSON;
var swDroppedPrefs = FIREFOX_DROPPED_PREFS_JSON;
function swPatchJuggler(name, text) {
  for (const [file, anchor, replacement] of swJugglerPatches) {
    if (file !== name)
      continue;
    const found = text.split(anchor).length - 1;
    if (found !== 1)
      throw new Error(`stealthwright: a patch of Juggler finds its anchor ${found} times in ${name} (expected 1): this Firefox build is not supported`);
    text = text.replace(anchor, () => replacement);
  }
  return text;
}
function swRewriteZip(buffer, edit, names) {
  const zlib = require("zlib");
  let end = buffer.length - 22;
  while (end >= 0 && buffer.readUInt32LE(end) !== 0x06054b50)
    end--;
  if (end < 0)
    throw new Error("stealthwright: omni.ja is not a zip archive");
  const count = buffer.readUInt16LE(end + 10);
  let position = buffer.readUInt32LE(end + 16);
  const parts = [], central = [], missing = new Set(names);
  let offset = 0;
  for (let i = 0; i < count; i++) {
    if (buffer.readUInt32LE(position) !== 0x02014b50)
      throw new Error("stealthwright: bad central directory in omni.ja");
    const flags = buffer.readUInt16LE(position + 8);
    const method = buffer.readUInt16LE(position + 10);
    const compressedSize = buffer.readUInt32LE(position + 20);
    const nameLength = buffer.readUInt16LE(position + 28);
    const headerLength = 46 + nameLength + buffer.readUInt16LE(position + 30) + buffer.readUInt16LE(position + 32);
    const local = buffer.readUInt32LE(position + 42);
    const name = buffer.toString("utf8", position + 46, position + 46 + nameLength);
    const header = Buffer.from(buffer.subarray(position, position + headerLength));
    const localNameLength = buffer.readUInt16LE(local + 26);
    const dataStart = local + 30 + localNameLength + buffer.readUInt16LE(local + 28);
    let chunks;
    if (missing.has(name)) {
      missing.delete(name);
      let data = buffer.subarray(dataStart, dataStart + compressedSize);
      if (method === 8)
        data = zlib.inflateRawSync(data);
      else if (method !== 0)
        throw new Error(`stealthwright: ${name} has an unknown compression in omni.ja`);
      const body = Buffer.from(edit(name, data.toString("utf8")), "utf8");
      const crc = zlib.crc32(body) >>> 0;
      const localHeader = Buffer.from(buffer.subarray(local, local + 30 + localNameLength));
      localHeader.writeUInt16LE(flags & ~8, 6);
      localHeader.writeUInt16LE(0, 8);
      localHeader.writeUInt32LE(crc, 14);
      localHeader.writeUInt32LE(body.length, 18);
      localHeader.writeUInt32LE(body.length, 22);
      localHeader.writeUInt16LE(0, 28);
      header.writeUInt16LE(flags & ~8, 8);
      header.writeUInt16LE(0, 10);
      header.writeUInt32LE(crc, 16);
      header.writeUInt32LE(body.length, 20);
      header.writeUInt32LE(body.length, 24);
      chunks = [localHeader, body];
    } else {
      if (flags & 8)
        throw new Error(`stealthwright: ${name} has a data descriptor in omni.ja`);
      chunks = [buffer.subarray(local, dataStart + compressedSize)];
    }
    header.writeUInt32LE(offset, 42);
    for (const chunk of chunks) {
      parts.push(chunk);
      offset += chunk.length;
    }
    central.push(header);
    position += headerLength;
  }
  if (missing.size)
    throw new Error(`stealthwright: ${[...missing].join(", ")} not found in omni.ja: this Firefox build is not supported`);
  const directory = Buffer.concat(central);
  const record = Buffer.from(buffer.subarray(end, end + 22));
  record.writeUInt16LE(count, 8);
  record.writeUInt16LE(count, 10);
  record.writeUInt32LE(directory.length, 12);
  record.writeUInt32LE(offset, 16);
  record.writeUInt16LE(0, 20);
  return Buffer.concat([...parts, directory, record]);
}
function swPatchedInstall(executable, description, sources, build) {
  const fs = require("fs"), path = require("path"), crypto = require("crypto");
  let revision = null;
  for (let dir = path.dirname(executable); path.dirname(dir) !== dir; dir = path.dirname(dir)) {
    if (/^[a-z]+(-[a-z]+)*-\d+$/.test(path.basename(dir))) {
      revision = dir;
      break;
    }
  }
  if (!revision)
    throw new Error(`stealthwright: ${executable} is not in a folder of a Playwright browser revision`);
  const relative = path.relative(revision, executable);
  const root = path.dirname(relative) === "." ? revision : path.join(revision, relative.split(path.sep)[0]);
  const stats = sources.map((source) => {
    const stat = fs.statSync(source);
    return [path.relative(root, source), stat.size, stat.mtimeMs];
  });
  const key = crypto.createHash("sha256").update(JSON.stringify([description, root, stats])).digest("hex").slice(0, 12);
  const target = path.join(revision, "stealthwright-" + key);
  const copied = path.join(target, path.relative(root, executable));
  const marker = path.join(target, ".stealthwright");
  if (fs.existsSync(marker))
    return copied;
  const replaced = new Map(sources.map((source) => [path.resolve(source), build(source)]));
  const temp = `${target}.${process.pid}.${Date.now()}.tmp`;
  const mirror = (from, to) => {
    fs.mkdirSync(to, { recursive: true });
    for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
      if (entry.name.startsWith("stealthwright-"))
        continue;
      const source = path.join(from, entry.name), destination = path.join(to, entry.name);
      if (entry.isDirectory())
        mirror(source, destination);
      else if (entry.isSymbolicLink())
        fs.symlinkSync(fs.readlinkSync(source), destination);
      else if (replaced.has(path.resolve(source)))
        fs.writeFileSync(destination, replaced.get(path.resolve(source)), { mode: fs.statSync(source).mode });
      else {
        try {
          fs.linkSync(source, destination);
        } catch {
          fs.copyFileSync(source, destination);
        }
      }
    }
  };
  try {
    mirror(root, temp);
    fs.writeFileSync(path.join(temp, ".stealthwright"), "");
    fs.renameSync(temp, target);
  } catch (error) {
    fs.rmSync(temp, { recursive: true, force: true });
    if (!fs.existsSync(marker))
      throw error;
  }
  for (const name of fs.readdirSync(revision)) {
    if (name.startsWith("stealthwright-") && name !== path.basename(target)) {
      try {
        fs.rmSync(path.join(revision, name), { recursive: true, force: true });
      } catch {
      }
    }
  }
  return copied;
}
function swPatchedFirefox(executable) {
  const fs = require("fs"), path = require("path");
  const executableDir = path.dirname(executable);
  const omni = [path.join(executableDir, "omni.ja"), path.join(executableDir, "..", "Resources", "omni.ja")].find((file) => fs.existsSync(file));
  if (!omni)
    throw new Error(`stealthwright: no omni.ja next to ${executable}`);
  const config = path.join(path.dirname(omni), "playwright.cfg");
  const names = [...new Set(swJugglerPatches.map(([file]) => file))];
  const sources = fs.existsSync(config) ? [omni, config] : [omni];
  return swPatchedInstall(executable, [swJugglerPatches, swDroppedPrefs], sources, (source) => {
    if (source === config)
      return swPatchPrefs(fs.readFileSync(source, "utf8"));
    return swRewriteZip(fs.readFileSync(source), swPatchJuggler, names);
  });
}
function swPatchPrefs(text) {
  for (const name of swDroppedPrefs)
    text = text.replace(new RegExp(`^[ \\t]*pref\\(${JSON.stringify(name).replace(/\./g, "\\.")},[^\\n]*\\n?`, "gm"), "");
  return text;
}
"""


# WebKit: the browser is native code.
# - Console: the Console domain (enabled by Playwright from the start) makes console calls about
#   forty times slower, relative to plain JavaScript work. It is enabled only while a client listens
#   to console messages, on the page, its frames and its workers. Enabled later on a session, it
#   replays the messages it kept: they come before its response and are dropped. A new session
#   (another process after a navigation) keeps them, as Playwright does.
# - Page errors: Playwright reads them from the Console domain too (WebKit's Debugger never pauses
#   in Playwright's build, so the way of Chromium is closed). The bootstrap script, run in each new
#   document before its scripts, listens to "error" and "unhandledrejection" with the functions of the
#   document as they are before any script of the page (the getters of ErrorEvent and
#   PromiseRejectionEvent, Error.isError, own data properties: no code of the page is called, not even
#   a getter or a Proxy trap), and sends them to the driver through a binding of its own, whose global
#   it takes and deletes at once. A page error costs one native call; the driver drops it while no
#   client listens.
# - navigator.webdriver: Playwright.exe (Windows) marks each page as controlled by automation with
#   WKPageSetControlledByAutomation(page, true). The driver launches a copy of the install made of
#   hard links, as for Firefox, whose Playwright.exe imports WKPageSetAddsVisitedLinks instead (same
#   signature, true is its default): navigator.webdriver is the browser's own false. Elsewhere, and
#   with an executable_path, the bootstrap script puts a getter that says false when the native one
#   says true: a bound function, which JavaScriptCore prints as native code with the name of its target.
# - Out of macOS, the user agent of Playwright's WebKit is the one of Safari on a Mac, while
#   navigator.platform says Win32 (or Linux): with a Mac user agent, the platform says MacIntel.
WEBKIT_HELPER = """\
function swWkConsole(session, enabled, fresh) {
  if (!!session._swConsole === enabled)
    return Promise.resolve();
  session._swConsole = enabled;
  session._swConsoleReady = !!(enabled && fresh);
  if (!enabled)
    return session.send("Console.disable").catch(() => {
    });
  return session.send("Console.enable").then(() => {
    session._swConsoleReady = session._swConsole;
  }, () => {
  });
}
function swPatchedWebKit(executable) {
  if (process.platform !== "win32")
    return executable;
  const fs = require("fs");
  const from = Buffer.from("WKPageSetControlledByAutomation\0", "latin1");
  const to = Buffer.alloc(from.length);
  to.write("WKPageSetAddsVisitedLinks", "latin1");
  return swPatchedInstall(executable, ["WKPageSetControlledByAutomation", "WKPageSetAddsVisitedLinks"], [executable], (source) => {
    const buffer = fs.readFileSync(source);
    const at = buffer.indexOf(from);
    if (at < 0 || buffer.indexOf(from, at + 1) >= 0)
      throw new Error(`stealthwright: ${source} does not import WKPageSetControlledByAutomation once: this WebKit build is not supported`);
    to.copy(buffer, at);
    return buffer;
  });
}
var swWebdriverScript = "(() => { const prototype = globalThis.Navigator?.prototype; const descriptor = prototype && Object.getOwnPropertyDescriptor(prototype, 'webdriver'); if (!descriptor || !descriptor.get || Reflect.apply(descriptor.get, navigator, []) !== true) return; const get = ({ webdriver() { return false; } }).webdriver.bind(null); Object.defineProperty(get, 'name', { value: 'get webdriver' }); Object.defineProperty(prototype, 'webdriver', { get, set: undefined, enumerable: descriptor.enumerable, configurable: descriptor.configurable }); })()";
var swPageErrorScript = `(() => {
  const g = globalThis, send = g[SW_ERROR_BINDING];
  if (typeof send !== "function")
    return;
  try {
    delete g[SW_ERROR_BINDING];
  } catch {
  }
  const own = Object.getOwnPropertyDescriptor, proto = Object.getPrototypeOf, apply = Reflect.apply, quote = JSON.stringify;
  const isError = Error.isError, add = EventTarget.prototype.addEventListener;
  const getter = (type, name) => own(type.prototype, name).get;
  const eventError = getter(ErrorEvent, "error"), eventMessage = getter(ErrorEvent, "message");
  const eventFile = getter(ErrorEvent, "filename"), eventLine = getter(ErrorEvent, "lineno"), eventColumn = getter(ErrorEvent, "colno");
  const reason = getter(PromiseRejectionEvent, "reason");
  const prototypes = [Error, EvalError, RangeError, ReferenceError, SyntaxError, TypeError, URIError, globalThis.AggregateError, globalThis.DOMException].filter(Boolean).map((type) => type.prototype);
  const data = (object, key) => {
    for (let current = object; current; current = proto(current)) {
      if (current !== object && !prototypes.includes(current))
        return undefined;
      const descriptor = own(current, key);
      if (descriptor)
        return typeof descriptor.value === "string" ? descriptor.value : undefined;
    }
  };
  const describe = (value) => {
    if (isError(value))
      return [data(value, "name") ?? "Error", data(value, "message") ?? "", data(value, "stack") ?? "", true];
    if (value === null || typeof value !== "object" && typeof value !== "function")
      return ["", String(value), "", false];
    return ["", "", "", false];
  };
  const post = (kind, value, text, url, line, column) => {
    const [name, message, stack, error] = describe(value);
    try {
      send("{" + [["kind", kind], ["name", name], ["message", message], ["stack", stack], ["text", text], ["url", url]].map(([k, v]) => quote(k) + ":" + quote(String(v))).join(",") + ',"error":' + error + ',"line":' + (+line || 0) + ',"column":' + (+column || 0) + "}");
    } catch {
    }
  };
  apply(add, g, ["error", (event) => {
    try {
      post("error", apply(eventError, event, []), apply(eventMessage, event, []), apply(eventFile, event, []), apply(eventLine, event, []), apply(eventColumn, event, []));
    } catch {
    }
  }]);
  apply(add, g, ["unhandledrejection", (event) => {
    try {
      post("rejection", apply(reason, event, []), "", "", 0, 0);
    } catch {
    }
  }]);
})()`;
"""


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
              HEADLESS_SCREEN_HELPER + HEADLESS_IDENTITY_HELPER + LINUX_LANGUAGE_HELPER + WEBRTC_HELPER + "function shouldProxyLoopback(bypass) {"),
        Patch("linux display language", BROWSER_TYPE,
              "          env: this.amendEnvironment(env, prepared.userDataDir, isPersistent, options),\n",
              "          env: swLinuxLanguage(this.amendEnvironment(env, prepared.userDataDir, isPersistent, options), prepared.browserArguments, options, this._name),\n"),
        Patch("webrtc outside the proxy", BROWSER_TYPE,
              "        await this.prepareUserDataDir(options, userDataDir);\n",
              "        swWebRtcPolicy(this._name, options, userDataDir);\n        await this.prepareUserDataDir(options, userDataDir);\n"),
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
            "    if (!browserOptions.headful && options.deviceScaleFactor === void 0 && !options.isMobile && !process.env.STEALTHWRIGHT_KEEP_HEADLESS_SCREEN)\n"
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
    # setContent: Playwright learns that the document was opened from a console.debug() of the page,
    # which never comes while the console is off. The document is written open instead, its
    # lifecycle cleared, then closed: its load events can only come after.
    patches.append(Patch(
        "setContent without console",
        FRAMES,
        "          const tagPromise = new ManualPromise();\n"
        "          this._page.frameManager._consoleMessageTags.set(tag, () => {\n"
        "            this._onClearLifecycle();\n"
        "            tagPromise.resolve();\n"
        "          });\n"
        "          progress2.setAllowConcurrentOrNestedRaces(true);\n"
        "          const lifecyclePromise = progress2.race(tagPromise).then(() => this.waitForLoadState(progress2, waitUntil));\n"
        "          const contentPromise = progress2.race(context.evaluate(({ html: html2, tag: tag2 }) => {\n"
        "            document.open();\n"
        "            console.debug(tag2);\n"
        "            document.write(html2);\n"
        "            document.close();\n"
        "          }, { html, tag }));\n"
        "          await Promise.all([contentPromise, lifecyclePromise]);\n"
        "          progress2.setAllowConcurrentOrNestedRaces(false);\n",
        "          await progress2.race(context.evaluate(({ html: html2 }) => {\n"
        "            document.open();\n"
        "            document.write(html2);\n"
        "          }, { html }));\n"
        "          this._onClearLifecycle();\n"
        "          await progress2.race(context.evaluate(() => {\n"
        "            document.close();\n"
        "          }));\n"
        "          await this.waitForLoadState(progress2, waitUntil);\n",
    ))

    # Firefox: patched Juggler (navigator.webdriver, console listener while a client listens).
    patches += [
        Patch("firefox juggler helper", FIREFOX, "var init_firefox = __esm({",
              FIREFOX_HELPER.replace("JUGGLER_PATCHES_JSON", json.dumps(JUGGLER_PATCHES)).replace("FIREFOX_DROPPED_PREFS_JSON", json.dumps(FIREFOX_DROPPED_PREFS)) + "var init_firefox = __esm({"),
        Patch(
            "firefox patched executable",
            FIREFOX,
            "      connectToTransport(transport, options) {\n        return FFBrowser.connect(",
            "      async _swPatchExecutable(executable) {\n"
            "        return swPatchedFirefox(executable);\n"
            "      }\n"
            "      connectToTransport(transport, options) {\n        return FFBrowser.connect(",
        ),
        Patch(
            "patched executable of the registry",
            BROWSER_TYPE,
            "          executable = registryExecutable.executablePathOrDie(this.attribution.playwright.options.sdkLanguage);\n",
            "          executable = registryExecutable.executablePathOrDie(this.attribution.playwright.options.sdkLanguage);\n"
            "          if (this._swPatchExecutable)\n"
            "            executable = await this._swPatchExecutable(executable);\n",
        ),
        Patch(
            "firefox console of a page",
            FF_PAGE,
            "      _reportAsNew(error) {\n",
            "      async _swUpdateEventDomains() {\n"
            '        const enabled = swWantsEvent(this._page, "console");\n'
            "        if (enabled === !!this._swConsole)\n"
            "          return;\n"
            "        this._swConsole = enabled;\n"
            '        await this._session.send("Page.swSetConsoleEnabled", { enabled });\n'
            "      }\n"
            "      _reportAsNew(error) {\n",
        ),
        Patch(
            "firefox console text (page)",
            FF_PAGE,
            "args.map((arg2) => createHandle3(context, arg2)), location2, void 0, timestamp);\n",
            "args.map((arg2) => createHandle3(context, arg2)), location2, payload.swText, timestamp);\n",
        ),
        Patch(
            "firefox console text (worker)",
            FF_PAGE,
            "args.map((arg2) => createHandle3(context, arg2)), location2, void 0, Date.now());\n",
            "args.map((arg2) => createHandle3(context, arg2)), location2, event2.swText, Date.now());\n",
        ),
        Patch(
            "firefox console arguments switch",
            FIREFOX,
            '          "MOZ_DISABLE_SAFE_MODE_KEY": "1",\n          ...env\n',
            '          "MOZ_DISABLE_SAFE_MODE_KEY": "1",\n          ...env,\n'
            "          ...process.env.STEALTHWRIGHT_CONSOLE_ARGS ? { STEALTHWRIGHT_CONSOLE_ARGS: process.env.STEALTHWRIGHT_CONSOLE_ARGS } : {}\n",
        ),
        Patch(
            "firefox console of a context",
            FF_BROWSER,
            "      async initialize() {\n        assert(!this._ffPages().length);\n",
            "      async _swUpdateContextEventDomains() {\n"
            '        const enabled = swContextWants(this, "console");\n'
            "        if (enabled === !!this._swConsole)\n"
            "          return;\n"
            "        this._swConsole = enabled;\n"
            '        await this._browser.session.send("Browser.swSetConsoleEnabled", { browserContextId: this._browserContextId, enabled });\n'
            "      }\n"
            "      async initialize() {\n        assert(!this._ffPages().length);\n",
        ),
    ]
    # WebKit: console while a client listens, page errors by a binding, navigator.webdriver,
    # platform of the user agent.
    error_binding = _random_identifier()
    patches += [
        Patch("webkit helper", WK_PAGE, "var init_wkPage = __esm({",
              WEBKIT_HELPER.replace("SW_ERROR_BINDING", json.dumps(error_binding)) + "var init_wkPage = __esm({"),
        Patch(
            "webkit patched executable",
            WEBKIT,
            "      connectToTransport(transport, options) {\n        return WKBrowser.connect(",
            "      async _swPatchExecutable(executable) {\n"
            "        return swPatchedWebKit(executable);\n"
            "      }\n"
            "      connectToTransport(transport, options) {\n        return WKBrowser.connect(",
        ),
        Patch(
            "webkit page error binding",
            WK_PAGE,
            '          promises2.push(session.send("Runtime.addBinding", { name: PageBinding.kBindingName }));\n',
            '          promises2.push(session.send("Runtime.addBinding", { name: PageBinding.kBindingName }));\n'
            f'        promises2.push(session.send("Runtime.addBinding", {{ name: {json.dumps(error_binding)} }}));\n',
        ),
        Patch(
            "webkit page errors from the binding",
            WK_PAGE,
            '          eventsHelper.addEventListener(this._session, "Runtime.bindingCalled", (event) => this._onBindingCalled(event.contextId, event.argument)),\n',
            f'          eventsHelper.addEventListener(this._session, "Runtime.bindingCalled", (event) => event.name === {json.dumps(error_binding)} ? this._swOnPageError(event.argument) : this._onBindingCalled(event.contextId, event.argument)),\n',
        ),
        Patch(
            "webkit page errors not from the console",
            WK_PAGE,
            "      _onConsoleMessage(event) {\n"
            "        const { type: type3, level, text: text2, parameters, url: url3, line: lineNumber, column: columnNumber, source: source14 } = event.message;\n"
            '        if (level === "error" && source14 === "javascript") {\n',
            "      _swOnPageError(argument) {\n"
            '        if (!swWantsEvent(this._page, "pageError"))\n'
            "          return;\n"
            "        let report;\n"
            "        try {\n"
            "          report = JSON.parse(argument);\n"
            "        } catch {\n"
            "          return;\n"
            "        }\n"
            "        const error = new Error();\n"
            '        if (report.kind === "rejection") {\n'
            '          error.name = "Unhandled Promise Rejection";\n'
            "          error.message = report.error ? (report.message ? `${report.name}: ${report.message}` : report.name) : report.message || \"[object Object]\";\n"
            '          error.stack = "";\n'
            "        } else {\n"
            "          error.name = report.error ? report.name : \"\";\n"
            "          error.message = report.error ? report.message : report.text;\n"
            "          const head = report.error ? (report.message ? `${report.name}: ${report.message}` : report.name) : report.text;\n"
            "          const frames = report.error ? report.stack.split(\"\\n\").filter(Boolean).map((line) => {\n"
            '            const at = line.lastIndexOf("@");\n'
            "            return { name: at > 0 ? line.slice(0, at) : \"\", location: line.slice(at + 1) };\n"
            "          }) : [];\n"
            "          if (frames.length)\n"
            "            frames[0].location = `${report.url}:${report.line}:${report.column}`;\n"
            "          else\n"
            '            frames.push({ name: "", location: `${report.url}:${report.line}:${report.column}` });\n'
            "          error.stack = head + \"\\n\" + frames.filter((frame) => frame.location !== \"[native code]\").map((frame) => `    at ${frame.name || \"unknown\"} (${frame.location})`).join(\"\\n\");\n"
            "        }\n"
            "        this._page.addPageError(error, { url: report.url || \"\", lineNumber: Math.max(report.line - 1, 0), columnNumber: Math.max(report.column - 1, 0) });\n"
            "      }\n"
            "      _onConsoleMessage(event) {\n"
            "        const { type: type3, level, text: text2, parameters, url: url3, line: lineNumber, column: columnNumber, source: source14 } = event.message;\n"
            '        if (level === "error" && source14 === "javascript") {\n'
            "          this._lastConsoleMessage = null;\n"
            "          return;\n"
            "        }\n"
            '        if (level === "error" && source14 === "javascript") {\n',
        ),
        Patch(
            "webkit console on new sessions",
            WK_PAGE,
            '        else\n          promises2.push(session.send("Console.enable"));\n',
            "        else\n          promises2.push(swWkConsole(session, this._swWantsConsole(), true));\n",
        ),
        Patch(
            "webkit console messages of the page",
            WK_PAGE,
            '          eventsHelper.addEventListener(this._session, "Console.messageAdded", (event) => this._onConsoleMessage(event)),\n'
            '          eventsHelper.addEventListener(this._session, "Console.messageRepeatCountUpdated", (event) => this._onConsoleRepeatCountUpdated(event)),\n',
            '          eventsHelper.addEventListener(this._session, "Console.messageAdded", ((session) => (event) => session._swConsoleReady && this._onConsoleMessage(event))(this._session)),\n'
            '          eventsHelper.addEventListener(this._session, "Console.messageRepeatCountUpdated", ((session) => (event) => session._swConsoleReady && this._onConsoleRepeatCountUpdated(event))(this._session)),\n',
        ),
        Patch(
            "webkit console of frame sessions",
            WK_PAGE,
            '          eventsHelper.addEventListener(this._session, "Console.messageAdded", (event) => this._page._onConsoleMessage(event)),\n'
            '          eventsHelper.addEventListener(this._session, "Console.messageRepeatCountUpdated", (event) => this._page._onConsoleRepeatCountUpdated(event))\n'
            "        ];\n"
            '        await this._session.send("Console.enable");\n',
            '          eventsHelper.addEventListener(this._session, "Console.messageAdded", (event) => this._session._swConsoleReady && this._page._onConsoleMessage(event)),\n'
            '          eventsHelper.addEventListener(this._session, "Console.messageRepeatCountUpdated", (event) => this._session._swConsoleReady && this._page._onConsoleRepeatCountUpdated(event))\n'
            "        ];\n"
            "        await swWkConsole(this._session, this._page._swWantsConsole(), true);\n",
        ),
        Patch(
            "webkit console switch",
            WK_PAGE,
            "      _calculateBootstrapScript() {\n        const scripts = [];\n",
            "      _swWantsConsole() {\n"
            '        return swWantsEvent(this._page, "console");\n'
            "      }\n"
            "      async _swUpdateEventDomains() {\n"
            "        const enabled = this._swWantsConsole();\n"
            "        const sessions = [this._session, this._provisionalPage?._session, ...[...this._targetIdToFrameSession.values()].map((frame) => frame._session)].filter(Boolean);\n"
            '        const workers = enabled;\n'
            "        await Promise.all([\n"
            "          ...sessions.map((session) => swWkConsole(session, enabled, false)),\n"
            "          ...[...this._workers._workerSessions.values()].map((session) => swWkConsole(session, workers, false))\n"
            "        ]);\n"
            "      }\n"
            "      _calculateBootstrapScript() {\n        const scripts = [];\n        scripts.push(swPageErrorScript, swWebdriverScript);\n",
        ),
        Patch(
            "webkit platform of the user agent",
            WK_PAGE,
            "        if (contextOptions.userAgent)\n"
            '          promises2.push(session.send("Page.overrideUserAgent", { value: contextOptions.userAgent }));\n',
            "        if (contextOptions.userAgent)\n"
            '          promises2.push(session.send("Page.overrideUserAgent", { value: contextOptions.userAgent }));\n'
            '        if (process.platform !== "darwin" && /\\(Macintosh;/.test(contextOptions.userAgent || ""))\n'
            '          promises2.push(session.send("Page.overridePlatform", { value: "MacIntel" }));\n',
        ),
        Patch(
            "webkit console of workers",
            WK_WORKERS,
            '            workerSession.on("Console.messageAdded", (event2) => this._onConsoleMessage(worker, event2));\n'
            "            Promise.all([\n"
            '              workerSession.send("Runtime.enable"),\n'
            '              workerSession.send("Console.enable"),\n',
            '            workerSession.on("Console.messageAdded", (event2) => workerSession._swConsoleReady && this._onConsoleMessage(worker, event2));\n'
            "            Promise.all([\n"
            '              workerSession.send("Runtime.enable"),\n'
            '              swWkConsole(workerSession, swWantsEvent(this._page, "console"), true),\n',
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
