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
| Switches propres à l'automatisation | Retirés : `--disable-extensions`, `--disable-default-apps`, `--disable-component-update`, `--disable-popup-blocking`. |
| Globaux `__playwright__binding__*` | Renommés en identifiants aléatoires tirés à chaque construction, et le binding n'est ajouté qu'au monde principal de chaque document. |
| `//# sourceURL=` des scripts d'init lus depuis un fichier | Retiré côté client. |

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

En headless, Chrome s'annonce `HeadlessChrome` dans son user agent : stealthwright n'y touche pas.

## Limites

- `page.on("console")` et `page.on("pageerror")` ne reçoivent plus rien : ces événements viennent du
  domaine `Runtime`, qui n'est plus activé. Même chose pour la console et les erreurs des workers.
- Une fonction exposée (`expose_function`, `expose_binding`) est installée juste après la création du
  document : un script exécuté au tout début du document (script d'init) ne peut pas encore l'appeler.
- Seul Chromium est patché ; Firefox et WebKit restent ceux de Playwright.
- L'émulation du focus (`Emulation.setFocusEmulationEnabled`) est conservée.

## Tests

```sh
uv venv .venv-test
uv pip install --python .venv-test pytest pytest-timeout playwright==1.66.0 dist/stealthwright-*.whl
.venv-test/Scripts/python -m pytest          # STEALTHWRIGHT_TEST_HEADED=1 pour voir le navigateur
```

`tests/test_stealth.py` sert une page de détection locale (`tests/pages/detect.html`) et vérifie
d'abord qu'elle détecte bien Playwright d'origine, puis qu'elle ne détecte pas stealthwright.
Sur Chrome 158, l'ancienne sonde de `Runtime.enable` (un getter sur `Error.stack`, lu par le
sérialiseur de DevTools) ne se déclenche plus. La page mesure plutôt le coût de `console.log` : avec
`Runtime` activé, chaque appel est sérialisé pour DevTools et coûte environ 15 fois plus cher,
rapporté à un calcul de référence. Mesuré : rapport d'environ 55 avec Playwright d'origine et
d'environ 3 avec stealthwright.

`tests/test_api.py` vérifie que l'API fonctionne toujours : navigation, saisie, iframes (y compris
cross-origin, dans un autre processus), popups, `expose_function`, scripts d'init, routes, workers,
service workers, contexte persistant et API asynchrone.

## Licence

Le constructeur est sous Apache-2.0. La roue produite contient Playwright (Apache-2.0, Microsoft),
modifié par les patchs décrits ci-dessus ; ses fichiers de licence sont recopiés dans la roue.
