# stealthwright

Playwright pour Python avec un driver Chromium que la détection d'automatisation ne voit pas.
S'utilise comme Playwright : seul l'import change.

```py
from stealthwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome", headless=False)
    page = browser.new_page()
    page.goto("https://example.com")
    print(page.evaluate("document.title"))
    browser.close()
```

Même rôle que patchright, mais indépendant : stealthwright ne dépend pas de `patchright-core`.
Le constructeur part de la roue officielle `playwright` de PyPI et patche lui-même son driver Node
(`driver/package/lib/coreBundle.js`) et son client Python, puis écrit une roue `stealthwright`.
Elle s'installe à côté de Playwright sans conflit.

## Construire et installer

```sh
python -m builder                                    # dernier Playwright, plateforme courante
python -m builder --playwright 1.66.0 --platform manylinux1_x86_64
python -m builder --wheel playwright-1.66.0-py3-none-win_amd64.whl
pip install dist/stealthwright-1.66.0-py3-none-win_amd64.whl
pip install "dist/stealthwright-1.66.0-py3-none-win_amd64.whl[fingerprint]"  # avec stealthwright.fingerprint
stealthwright install chrome                          # ou: chromium
```

Le constructeur n'a besoin que de la bibliothèque standard (Python 3.10+). Chaque patch est ancré
dans un module précis du bundle et doit y trouver son texte exactement le nombre de fois prévu :
si une version de Playwright déplace le code, la construction s'arrête avec le nom du patch, elle ne
produit jamais un driver à moitié patché.

## Ce qui est patché

| Fuite | Correctif |
| --- | --- |
| `Runtime.enable` (pages, iframes, OOPIF) | Jamais envoyé. Les contextes d'exécution de chaque nouveau document sont créés par le driver : le monde isolé par `Page.createIsolatedWorld`, le monde principal retrouvé par `DOM.resolveNode` sur le document (l'identifiant de contexte est lu dans le `RemoteObjectId`). |
| `Runtime.enable` (workers, service workers) | Jamais envoyé. Le contexte est retrouvé par `Runtime.evaluate("globalThis")`. |
| `navigator.webdriver` | `--disable-blink-features=AutomationControlled`, fusionné avec un éventuel `--disable-blink-features` de l'utilisateur. |
| Switches propres à l'automatisation | Retirés : `--disable-extensions`, `--disable-default-apps`, `--disable-component-update`, `--disable-popup-blocking`, `--disable-ipc-flooding-protection` (sans lui, plus de 200 `history.replaceState()` en 10 secondes passent tous, ce qu'une page voit). |
| Fenêtre et écran du headless | Playwright donne une page de 1280×720 sur un écran de 1280×720 sans barre des tâches, ou, sans viewport, une fenêtre de 780×580 sur l'écran virtuel de 800×600. stealthwright déclare à Chrome un écran 1920×1080 avec la zone de travail du système (barre des tâches Windows de 48 px, barre de menus macOS de 25 px, barre GNOME de 32 px) et une fenêtre qui la remplit. Les pages prennent la taille de la fenêtre au lieu du viewport 1280×720, et les barres de défilement restent visibles (`--hide-scrollbars` est retiré). Un `viewport` explicite, un `--window-size` ou un `--screen-info` passé dans `args` reste prioritaire. Sans viewport émulé, les captures d'écran s'arrêtent au bord des barres de défilement (`visualViewport`, mesuré dans le monde isolé). |
| Fonctionnalités Chromium désactivées par Playwright | `MediaRouter` et `ThirdPartyStoragePartitioning` restent actives, comme dans un vrai Chrome. Sans `MediaRouter`, Fingerprint classe le navigateur `chromium_automation` (vérifié en isolant chaque switch sur un Chrome lancé à la main). Sans partitionnement, une iframe de ce site, imbriquée dans un autre site, lit le stockage de la page (test `storagePartitioning` de rebrowser). |
| Globaux `__playwright__binding__*` | Renommés en identifiants aléatoires tirés à chaque construction, et le binding n'est ajouté qu'au monde principal de chaque document. |
| Fonction native sans nom laissée par `Runtime.addBinding` | Le contrôleur des bindings la récupère et supprime la globale, dans la foulée de son ajout. |
| `//# sourceURL=` des scripts d'init lus depuis un fichier | Retiré côté client. |
| `HeadlessChrome/` dans l'user agent (headless) | `--headless` fait dire `HeadlessChrome/` à tous les user agents, y compris celui qu'un service worker reçoit du navigateur à son démarrage, hors de portée de CDP. Seul le switch `--user-agent` l'atteint, mais Chrome ne remplit alors que les Client Hints de base. Au premier lancement d'un exécutable, stealthwright le lance donc brièvement en headless sur une page locale (`--dump-dom`) qui écrit son user agent et toutes ses Client Hints, et garde le résultat en cache (`<temp>/stealthwright/identity-*.json`, une entrée par exécutable et par version ; environ 1 s, une seule fois). Le navigateur est ensuite lancé avec `--user-agent=…Chrome/<version>.0.0.0…`, et le driver redonne les Client Hints complètes aux pages, aux workers et aux service workers. Si la sonde échoue, le driver retombe sur une surcharge CDP (pages et workers dédiés seulement). Une option `user_agent` du contexte ou un `--user-agent` dans `args` reste prioritaire. |
| Navigateur sans `channel` | Playwright prend son propre Chromium, qui n'a pas la marque « Google Chrome » dans ses Client Hints (rebrowser-bot-detector : « Chrome for Testing »). Lui donner cette marque serait un mensonge que trahit l'absence de Widevine. Sans `channel` ni `executable_path`, stealthwright prend donc le Google Chrome stable installé, en fenêtré comme en headless, et ne revient au Chromium de Playwright que si Chrome n'est pas installé. `STEALTHWRIGHT_BUNDLED_CHROMIUM=1` garde le Chromium de Playwright. |
| Headless avec le Chromium de Playwright | Playwright prend `chromium-headless-shell`, qui n'a pas de cadre de fenêtre (`outerHeight` = `innerHeight`) et se déclare `HeadlessChrome` dans ses Client Hints. stealthwright prend le Chromium complet (nouveau headless) s'il est installé (`stealthwright install chromium` installe les deux). `STEALTHWRIGHT_HEADLESS_SHELL=1` garde le shell. |

### `isolated_context`

`Page.evaluate`, `Page.evaluate_handle`, `Page.wait_for_function` et les mêmes méthodes de `Frame` prennent
l'option `isolated_context` (par défaut `True`) : le code s'exécute dans un monde isolé, qui partage
le DOM avec la page mais pas ses variables JavaScript. Une page ne peut donc pas observer l'évaluation
(prototypes détournés, getters piégés). Pour lire une variable de la page :

```py
page.evaluate("window.maVariable", isolated_context=False)
```

Les locators et les `ElementHandle` travaillent déjà dans le monde isolé, comme dans Playwright.

## Configuration la plus discrète

```py
p.chromium.launch_persistent_context(
    user_data_dir="profil",
    channel="chrome",     # le vrai Chrome plutôt que Chromium
    headless=False,
    no_viewport=True,     # pas de taille de fenêtre émulée
    # ni user_agent ni en-têtes personnalisés
)
```

Le headless (`headless=True`, de préférence avec `channel="chrome"`) passe aussi les tests ci-dessous,
mais le mode fenêtré reste plus proche d'un vrai utilisateur (rendu GPU, polices, taille d'écran).

## Empreintes réalistes (browserforge)

`stealthwright.fingerprint` tire une empreinte avec le générateur de
[browserforge](https://github.com/daijro/browserforge) (réseau bayésien appris sur de vraies visites,
données du paquet `apify_fingerprint_datapoints`, installé par l'extra `fingerprint`). L'empreinte est
toujours celle d'un Chrome de bureau sur le système de la machine. Elle n'est appliquée que par
les switches de Chrome et par CDP, sans aucun script dans la page : les injecteurs de browserforge,
qui réécrivent `navigator`, `screen` ou WebGL par des `Proxy`, ne sont pas repris.

```py
from stealthwright import fingerprint
from stealthwright.sync_api import sync_playwright

fp = fingerprint.generate()            # langues de la machine ; locale="de-DE" pour d'autres
with sync_playwright() as p:
    browser = p.chromium.launch(**fingerprint.launch_options(fp, headless=True, channel="chrome"))
    page = browser.new_page()
```

| Appliqué | Comment |
| --- | --- |
| Écran, zone de travail, rapport de pixels, fenêtre (headless seulement) | `--screen-info` (taille en pixels physiques, `devicePixelRatio`, barre des tâches de l'empreinte), `--window-position` et `--window-size` (taille extérieure de la fenêtre de l'empreinte). Pages et captures suivent. En fenêtré, l'écran et la fenêtre réels restent. |
| Langues | `--lang` et `--accept-lang` : `navigator.language(s)`, `Intl`, en-tête `Accept-Language`, aussi dans les workers. Par défaut celles de la machine, qui vont avec son fuseau horaire et le plus souvent avec son IP. Une locale seule est complétée comme le fait Chrome (`de-DE` → `de-DE, de, en-US, en`). |
| Nombre de cœurs | `navigator.hardwareConcurrency` par `Emulation.setHardwareConcurrencyOverride`, envoyé avant le premier script des pages, iframes, popups, workers dédiés et service workers. `launch_options` le passe au driver par `--stealthwright-hardware-concurrency=N`, retiré de la ligne de commande avant le lancement. |

Restent ceux du vrai navigateur et de la vraie machine : l'user agent et ses Client Hints (une
autre version de Chrome se trahit), le GPU (WebGL), `deviceMemory`, les polices, les codecs, le fuseau
horaire. Les changer demanderait des surcharges JavaScript, que les détecteurs repèrent plus
sûrement qu'une configuration courante.

`launch_options(fp, headless=..., args=[...], **options)` renvoie les options de `launch()` ou de
`launch_persistent_context()` ; les `args` passés viennent après ceux de l'empreinte et l'emportent.
`launch_args(fp, headless=...)` ne renvoie que les arguments. `fp.dumps()` et `fingerprint.loads()`
gardent une empreinte, pour la remontrer avec le même profil. `Screen(min_width=..., max_width=...)`
borne l'écran tiré : `fingerprint.generate(screen=fingerprint.Screen(min_width=1920))`.

## Console, erreurs de page et fonctions exposées

`page.on("console")`, `context.on("console")`, `page.on("pageerror")` et `context.on("weberror")`
fonctionnent, sans le domaine `Runtime` :

- la console passe par le domaine CDP `Console`, qui ne transmet que le texte du message ;
- les erreurs non rattrapées passent par le domaine `Debugger` : le navigateur s'arrête sur chaque
  exception non rattrapée (et chaque promesse rejetée sans gestionnaire), le driver relève l'erreur et
  relance aussitôt. Les points d'arrêt sont désactivés : une instruction `debugger;` ne bloque pas la page.

Chacun a un coût qu'une page peut mesurer, et n'est donc activé **que tant qu'un écouteur est
branché** (ou après un appel à `page.console_messages()` / `page.page_errors()`). Mesuré par rapport
à un calcul de référence : `console.log` coûte environ 3 fois plus cher avec un écouteur `console`
(contre 20 fois avec Playwright d'origine), et chaque `throw` environ 9 fois plus cher avec un
écouteur `pageerror`. Sans écouteur, rien n'est activé et rien ne se mesure. Pour la discrétion,
retirer l'écouteur (`page.remove_listener(...)`) dès qu'il ne sert plus.

Une fonction exposée (`expose_function`, `expose_binding`) peut être appelée dès le début du document,
y compris depuis un script d'init ou un `<script>` du `<head>` : tant que le driver n'a pas installé le
binding dans le nouveau document, les appels attendent dans la page et partent dès qu'il l'a fait. La
promesse renvoyée se résout normalement.

## Limites

- Les messages de console n'ont que leur texte : `message.args` est vide, et un objet s'affiche
  `[object Object]` (comme `String(objet)`).
- Les erreurs de page sont lues par le débogueur : pour une erreur dont la page a redéfini `stack`,
  ce getter est appelé, ce que la page peut voir. Seulement avec un écouteur `pageerror`.
- La console et les erreurs des service workers ne sont pas relevées (celles des workers dédiés oui).
- `STEALTHWRIGHT_KEEP_HEADLESS_USER_AGENT=1` garde l'user agent `HeadlessChrome` d'origine, et
  `STEALTHWRIGHT_KEEP_HEADLESS_SCREEN=1` l'écran, la fenêtre et le viewport 1280×720 de Playwright.
- En headless, sans viewport explicite, les pages font la taille de la fenêtre (1902×936 sous
  Windows), et les captures d'écran aussi (barres de défilement exclues). Un viewport de 1280×720
  sur un écran de même taille est justement ce que les détecteurs repèrent ; passer `viewport=` pour
  une autre taille.
- Sans Google Chrome installé (ou avec `channel="chromium"`), le Chromium de Playwright n'a pas la
  marque « Google Chrome » ni Widevine : rebrowser-bot-detector le signale (`useragent`). Installer
  Chrome (`stealthwright install chrome`).
- Le stockage des iframes tierces est partitionné, comme dans Chrome : contrairement à Playwright, une
  iframe d'un autre site ne partage pas le stockage qu'elle aurait en page principale.
- Media Router actif : une page qui utilise Cast ou la Presentation API peut déclencher la recherche
  d'appareils sur le réseau local, comme dans un Chrome normal.
- `stealthwright.fingerprint` ne change pas l'écran d'un navigateur fenêtré, ni le nombre de cœurs
  vu par un shared worker (Playwright ne s'y attache pas).
- Seul Chromium est patché ; Firefox et WebKit restent ceux de Playwright.
- L'émulation du focus (`Emulation.setFocusEmulationEnabled`) est conservée.

## Tests

```sh
uv venv .venv-test
uv pip install --python .venv-test pytest pytest-timeout playwright==1.66.0 apify_fingerprint_datapoints dist/stealthwright-*.whl
.venv-test/Scripts/python -m pytest          # STEALTHWRIGHT_TEST_HEADED=1 pour voir le navigateur
```

`tests/test_stealth.py` sert une page de détection locale (`tests/pages/detect.html`) et vérifie
d'abord qu'elle détecte bien Playwright d'origine, puis qu'elle ne détecte pas stealthwright.
Sur Chrome 158, l'ancienne sonde de `Runtime.enable` (un getter sur `Error.stack`, lu par le
sérialiseur de DevTools) ne se déclenche plus. La page mesure plutôt le coût de `console.log` : avec
`Runtime` activé, chaque appel est sérialisé pour DevTools et coûte environ 15 fois plus cher,
rapporté à un calcul de référence. Mesuré : rapport d'environ 55 avec Playwright d'origine et
d'environ 3 avec stealthwright.

`tests/test_events.py` couvre la console, les erreurs de page (y compris que les domaines `Console` et
`Debugger` ne coûtent rien tant que personne n'écoute), les fonctions exposées appelées dès le début du
document et l'user agent en headless (pages, workers, Client Hints).

Résultats du 2026-12-12 (Chrome 158, Windows), stealthwright fenêtré avec `no_viewport=True` et
headless : défis Cloudflare de scrapingcourse.com passés, leboncoin.fr (DataDome) chargé, BrowserScan
« Normal », deviceandbrowserinfo.com « You are human! », bot.sannysoft.com sans échec, Fingerprint
« Not detected », rebrowser-bot-detector entièrement vert, CreepJS 0 % « headless », en fenêtré
comme en headless (avant la correction de l'user agent des service workers, CreepJS donnait 33 % en
headless : sa section « Worker » lit l'user agent d'un service worker). Playwright d'origine est bloqué par Cloudflare et détecté partout ailleurs.
Mêmes résultats avec une empreinte browserforge appliquée par `stealthwright.fingerprint` (configs
`stealth-headless-fp` et `stealth-headed-fp`), sans incohérence relevée par CreepJS entre la page et
ses workers.

`tests/test_fingerprint.py` vérifie l'empreinte appliquée : écran, rapport de pixels et fenêtre en
headless, langues, `Accept-Language` et cœurs dans les pages, iframes, popups, workers et service
workers dès leur premier script, contexte persistant, et l'absence du switch interne sur la ligne de
commande.

`experiments/fp_bisect.py` lance Chrome à la main (sans automatisation pendant le chargement) avec un
ensemble de switches choisi, et relève le verdict de Fingerprint : c'est ainsi que `MediaRouter` a été
isolé.

`experiments/antibot.py` visite des pages publiques de détection de bots et des pages protégées par
Cloudflare et DataDome, et garde capture et texte de chaque page :

```sh
.venv-test/Scripts/python experiments/antibot.py sortie stealth-headless stealth-headed stock-headed
```

`tests/test_api.py` vérifie que l'API fonctionne toujours : navigation, saisie, iframes (y compris
cross-origin, dans un autre processus), popups, `expose_function`, scripts d'init, routes, workers,
service workers, contexte persistant et API asynchrone.

## Licence

Le constructeur est sous Apache-2.0. La roue produite contient Playwright (Apache-2.0, Microsoft),
modifié par les patchs décrits ci-dessus ; ses fichiers de licence sont recopiés dans la roue.
Elle contient aussi le générateur d'empreintes de browserforge (Apache-2.0, daijro), copié sans
modification dans `vendor/browserforge` (voir `VENDORED.md`) ; sa licence est recopiée dans la roue.
