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
        if (this._crPage._browserContext.needsPlaywrightBinding())
          await this._client.send("Runtime.addBinding", { name: PageBinding.kBindingName, executionContextId: mainContextId }).catch(() => {
          });
        if (isStale())
          return;
        this._onExecutionContextCreated({ id: mainContextId, name: "", auxData: { frameId, isDefault: true } });
      }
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


def driver_patches(binding_name: str, controller_name: str) -> list[Patch]:
    patches: list[Patch] = []

    # Launch switches: the ones that only an automated Chromium has.
    for switch in ("--disable-component-update", "--disable-default-apps", "--disable-extensions", "--disable-popup-blocking"):
        patches.append(Patch(f"switch {switch}", CHROMIUM_SWITCHES, f'      "{switch}",\n', ""))
    patches.append(Patch(
        "disable AutomationControlled",
        CHROMIUM,
        "        chromeArguments.push(...args);\n        return chromeArguments;\n      }\n      async waitForReadyState(",
        BLINK_FEATURES_MERGE,
    ))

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
            '        await Promise.all(mainContextIds.map((executionContextId) => this._client.send("Runtime.addBinding", { name: PageBinding.kBindingName, executionContextId }).catch(() => {\n'
            "        })));\n"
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
