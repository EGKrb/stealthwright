"""Patches of the Python client of Playwright, made on its syntax tree.

The package is renamed (playwright -> stealthwright) so that both can be installed side by side,
and Page/Frame evaluations get the isolated_context option, sent as isolatedContext to the
patched driver.
"""

from __future__ import annotations

import ast
from pathlib import Path

PACKAGE = "stealthwright"

# Methods that get isolated_context: the Page methods forward it to the main frame, the Frame
# methods send it with their channel call.
ISOLATED_CONTEXT_METHODS = {
    "Page": ("evaluate", "evaluate_handle", "wait_for_function"),
    "Frame": ("evaluate", "evaluate_handle", "wait_for_function"),
}
ISOLATED_CONTEXT_COMMANDS = ("evaluateExpression", "evaluateExpressionHandle", "waitForFunction")
ISOLATED_CONTEXT_ARGUMENT = "isolated_context: bool = True"


class ClientPatchError(RuntimeError):
    pass


class Tree:
    """A module of the package, parsed, then written back when the block ends."""

    def __init__(self, path: Path):
        self.path = path

    def __enter__(self) -> ast.Module:
        self.tree = ast.parse(self.path.read_text(encoding="utf-8"))
        return self.tree

    def __exit__(self, kind, value, traceback):
        if kind is None:
            self.path.write_text(ast.unparse(ast.fix_missing_locations(self.tree)) + "\n", encoding="utf-8")


def find(node: ast.AST, *names: str) -> ast.AST:
    for name in names:
        matches = [child for child in node.body if getattr(child, "name", None) == name]
        if len(matches) != 1:
            raise ClientPatchError(f"{name} found {len(matches)} times")
        node = matches[0]
    return node


def add_keyword_only(function: ast.FunctionDef | ast.AsyncFunctionDef, argument: str) -> str:
    parsed = ast.parse(f"def _(*, {argument}): pass").body[0].args
    function.args.kwonlyargs += parsed.kwonlyargs
    function.args.kw_defaults += parsed.kw_defaults
    return parsed.kwonlyargs[0].arg


def forward_isolated_context(function, keyword: str) -> None:
    """Adds isolated_context to the function and passes it on to every call that passes `expression`."""
    name = add_keyword_only(function, ISOLATED_CONTEXT_ARGUMENT)
    forwarded = 0
    for node in ast.walk(function):
        if isinstance(node, ast.Call) and any(k.arg == "expression" for k in node.keywords):
            node.keywords.append(ast.keyword(arg=keyword, value=ast.Name(id=name)))
            forwarded += 1
    if not forwarded:
        raise ClientPatchError(f"{function.name}: no call to forward isolated_context to")


def patch_isolated_context(package: Path) -> None:
    with Tree(package / "_impl" / "frame.py") as tree:
        for method in ISOLATED_CONTEXT_METHODS["Frame"]:
            forward_isolated_context(find(tree, "Frame", method), "isolatedContext")
    with Tree(package / "_impl" / "page.py") as tree:
        for method in ISOLATED_CONTEXT_METHODS["Page"]:
            forward_isolated_context(find(tree, "Page", method), "isolated_context")
    for api in ("async_api", "sync_api"):
        with Tree(package / api / "_generated.py") as tree:
            for class_name, methods in ISOLATED_CONTEXT_METHODS.items():
                for method in methods:
                    forward_isolated_context(find(tree, class_name, method), "isolated_context")

    # The client checks and filters what it sends: the new parameter is declared to it as well.
    with Tree(package / "_impl" / "protocol_channels.py") as tree:
        for command in ISOLATED_CONTEXT_COMMANDS:
            method = find(tree, "FrameChannel", command)
            add_keyword_only(method, "isolatedContext: Optional[bool] = None")
            params = next(node for node in ast.walk(method) if isinstance(node, ast.Dict))
            params.keys.append(ast.Constant("isolatedContext"))
            params.values.append(ast.Name(id="isolatedContext"))
    with Tree(package / "_impl" / "protocol" / "validator.py") as tree:
        schemes = {f"scheme['Frame{c[0].upper()}{c[1:]}Params']" for c in ISOLATED_CONTEXT_COMMANDS}
        patched = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) in schemes:
                optional = node.value.args[1]
                optional.keys.append(ast.Constant("isolatedContext"))
                optional.values.append(ast.Name(id="t_boolean"))
                patched += 1
        if patched != len(schemes):
            raise ClientPatchError(f"validator: {patched} of {len(schemes)} schemes patched")
    with Tree(package / "_impl" / "_protocol.py") as tree:
        commands = next(n.value for n in tree.body if isinstance(n, ast.AnnAssign) and ast.unparse(n.target) == "COMMANDS")
        frame = dict(zip((k.value for k in commands.keys), commands.values))["Frame"]
        for key, params in zip(frame.keys, frame.values):
            if key.value in ISOLATED_CONTEXT_COMMANDS:
                params.keys.append(ast.Constant("isolatedContext"))
                params.values.append(ast.Constant("boolean?"))


def patch_page_error_subscription(package: Path) -> None:
    """page.on("pageerror") and context.on("weberror") tell the driver, which only then catches page errors."""
    for module, owner, event in (("page.py", "Page", "PageError"), ("browser_context.py", "BrowserContext", "WebError")):
        with Tree(package / "_impl" / module) as tree:
            calls = [n for n in ast.walk(find(tree, owner)) if isinstance(n, ast.Call)
                     and isinstance(n.func, ast.Attribute) and n.func.attr == "_set_event_to_subscription_mapping"]
            if len(calls) != 1:
                raise ClientPatchError(f"{owner}: {len(calls)} subscription mappings")
            mapping = calls[0].args[0]
            mapping.keys.append(ast.parse(f"Events.{owner}.{event}", mode="eval").body)
            mapping.values.append(ast.Constant("pageError"))
    with Tree(package / "_impl" / "protocol" / "validator.py") as tree:
        schemes = {"scheme['PageUpdateSubscriptionParams']", "scheme['BrowserContextUpdateSubscriptionParams']"}
        patched = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) in schemes:
                fields = node.value.args[0]
                event = dict(zip((k.value for k in fields.keys), fields.values))["event"]
                event.args[0].elts.append(ast.Constant("pageError"))
                patched += 1
        if patched != len(schemes):
            raise ClientPatchError(f"validator: {patched} of {len(schemes)} subscription schemes patched")


def patch_page_error_without_page(package: Path) -> None:
    """A service worker's errors reach context.on("weberror") with no page (WebError.page is None)."""
    with Tree(package / "_impl" / "browser_context.py") as tree:
        handlers = [n for n in ast.walk(find(tree, "BrowserContext", "__init__"))
                    if isinstance(n, ast.FunctionDef) and n.name == "on_page_error"]
        calls = [n for h in handlers for n in ast.walk(h) if isinstance(n, ast.Call)
                 and ast.unparse(n) == "Page.from_(event['page'])"]
        if len(calls) != 1:
            raise ClientPatchError(f"BrowserContext: {len(calls)} page error handlers")
        replacement = ast.parse("Page.from_nullable(event.get('page'))", mode="eval").body
        calls[0].func, calls[0].args = replacement.func, replacement.args
    with Tree(package / "_impl" / "protocol_channels.py") as tree:
        subscripts = [n for n in ast.walk(find(tree, "BrowserContextChannel", "onPageError"))
                      if isinstance(n, ast.Dict) for v in n.values if ast.unparse(v) == "event['page']"]
        if len(subscripts) != 1:
            raise ClientPatchError(f"BrowserContextChannel.onPageError: {len(subscripts)} page fields")
        mapping = subscripts[0]
        index = [ast.unparse(v) for v in mapping.values].index("event['page']")
        mapping.values[index] = ast.parse("event.get('page')", mode="eval").body
    with Tree(package / "_impl" / "protocol" / "validator.py") as tree:
        nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assign)
                 and ast.unparse(n.targets[0]) == "scheme['BrowserContextPageErrorEvent']"]
        if len(nodes) != 1:
            raise ClientPatchError("validator: no page error event scheme")
        call = nodes[0].value
        required = call.args[0]
        index = [k.value for k in required.keys].index("page")
        key, value = required.keys.pop(index), required.values.pop(index)
        if len(call.args) < 2:
            call.args.append(ast.Dict(keys=[], values=[]))
        call.args[1].keys.append(key)
        call.args[1].values.append(value)


def patch_source_url(package: Path) -> None:
    """Init scripts read from a file keep no sourceURL comment, which their stack traces would show."""
    with Tree(package / "_impl" / "client_helper.py") as tree:
        find(tree, "add_source_url_to_script").body = ast.parse("return source").body


def rename_package(root: Path) -> Path:
    """Renames playwright/ to stealthwright/ and every import of it."""
    source = root / "playwright"
    for path in source.rglob("*.py"):
        with Tree(path) as tree:
            binds_package = False
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "playwright" or alias.name.startswith("playwright."):
                            alias.name = PACKAGE + alias.name[len("playwright"):]
                            binds_package |= alias.asname is None
                elif isinstance(node, ast.ImportFrom) and node.module and (
                    node.module == "playwright" or node.module.startswith("playwright.")
                ):
                    node.module = PACKAGE + node.module[len("playwright"):]
            if binds_package:
                for node in ast.walk(tree):
                    if isinstance(node, ast.Name) and node.id == "playwright":
                        node.id = PACKAGE
            # PyInstaller hooks name the package as a string.
            if path.parent.name == "__pyinstaller":
                for node in ast.walk(tree):
                    if isinstance(node, ast.Constant) and node.value == "playwright":
                        node.value = PACKAGE
    hooks = source / "_impl" / "__pyinstaller"
    for hook in hooks.glob("hook-playwright.*.py"):
        hook.rename(hook.with_name(hook.name.replace("hook-playwright.", f"hook-{PACKAGE}.")))
    target = root / PACKAGE
    source.rename(target)
    return target


def patch_client(root: Path) -> Path:
    package = rename_package(root)
    patch_isolated_context(package)
    patch_page_error_subscription(package)
    patch_page_error_without_page(package)
    patch_source_url(package)
    return package
