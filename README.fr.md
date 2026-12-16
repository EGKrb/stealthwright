# stealthwright

[English](README.md) | **Français**

Playwright pour Python avec un driver que la détection d'automatisation ne voit pas : Chromium
d'abord, Firefox et WebKit aussi (voir plus bas).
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
python -m builder --no-mubeng                        # sans Go : stealthwright.proxies demandera un mubeng installé à part
python -m builder --post 1                           # 1.66.0.post1 : une nouvelle construction, même Playwright
pip install dist/stealthwright-1.66.0-py3-none-win_amd64.whl
pip install "dist/stealthwright-1.66.0-py3-none-win_amd64.whl[fingerprint]"  # avec stealthwright.fingerprint
pip install "dist/stealthwright-1.66.0-py3-none-win_amd64.whl[http]"         # avec stealthwright.http (curl_cffi, brotli, zstandard)
pip install "dist/stealthwright-1.66.0-py3-none-win_amd64.whl[ipinfo]"       # avec stealthwright.ipinfo (requests, cachetools, aiohttp)
pip install "dist/stealthwright-1.66.0-py3-none-win_amd64.whl[geoip2]"       # avec stealthwright.geoip2 (requests, aiohttp, maxminddb)
pip install "dist/stealthwright-1.66.0-py3-none-win_amd64.whl[apscheduler]"  # avec stealthwright.apscheduler (tzlocal)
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
| WebRTC hors du proxy | WebRTC envoie son UDP sans passer par le proxy : par un serveur STUN, n'importe quelle page apprenait l'adresse de la machine (mesuré le 2026-12-15 avec un proxy : candidat `srflx` avec l'adresse de la box, sous Chrome 158 comme sous Firefox 162). Chromium : la préférence `webrtc.ip_handling_policy` vaut `disable_non_proxied_udp` dans le profil, que les contextes lisent aussi (le switch `--force-webrtc-ip-handling-policy` est sans effet) ; WebRTC n'a alors plus aucun candidat, avec ou sans proxy. Un profil persistant qui a sa propre valeur la garde ; sinon elle y est écrite. Firefox : `media.peerconnection.ice.proxy_only_if_behind_proxy`, qui ne coupe WebRTC que quand le contexte ou le navigateur a un proxy (`firefox_user_prefs` reste prioritaire). WebKit n'a pas WebRTC ici. `STEALTHWRIGHT_ALLOW_WEBRTC_UDP=1` laisse WebRTC tel quel. |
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
appliquée uniquement par les switches de Chrome et par CDP, sans aucun script dans la page. Les
injecteurs de browserforge (des `Proxy` qui réécrivent `navigator`, `screen` ou WebGL) ne sont pas
repris.

Ce que Chrome ne laisse pas changer sans script n'est pas inventé : le tirage est **conditionné par la
vraie machine**. Une sonde relève une fois ce que montre le navigateur que stealthwright va lancer :
user agent, Client Hints, en-têtes, GPU (WebGL), `deviceMemory`, polices installées, fuseau, langues et,
l'écran réel (Windows, Linux sous X11 ou XWayland, macOS). Elle lance ce navigateur quelques secondes en headless sur une page locale, et
son résultat reste un jour en cache dans `<temp>/stealthwright/machine-*.json`. Le réseau de
browserforge est contraint par ces valeurs (GPU, mémoire, polices, user agent le plus proche, écran en
fenêtré), et tire le reste pour aller avec : écran du headless, fenêtre, nombre de cœurs.

```py
from stealthwright import fingerprint
from stealthwright.sync_api import sync_playwright

fp = fingerprint.generate(headless=True)     # headless=False : écran réel, fenêtre tirée
with sync_playwright() as p:
    browser = p.chromium.launch(**fingerprint.launch_options(fp, channel="chrome"))
    page = browser.new_page()

# derrière un proxy : fuseau et langues de son IP de sortie
fp = fingerprint.generate(proxy="http://hote:port")
browser = p.chromium.launch(**fingerprint.launch_options(fp, proxy={"server": "http://hote:port"}))
```

| Élément | Valeur | Appliqué par |
| --- | --- | --- |
| User agent, Client Hints | réels (la version de Chrome se vérifie par ses fonctionnalités) | — (déjà ceux du navigateur) |
| En-têtes | ceux de Chrome (`sec-ch-ua`, `User-Agent`, `Accept` relevés par la sonde, `Sec-Fetch-*` d'une navigation tapée), `Accept-Language` des langues de l'empreinte ; dans `fp.headers`, pour un client HTTP qui doit se présenter pareil | `--accept-lang` |
| GPU, `deviceMemory`, polices | réels ; le reste de l'empreinte est tiré pour un appareil qui les a | — |
| Écran, rapport de pixels, zone de travail | headless : tirés (`Screen(...)` pour les borner). Fenêtré : l'écran réel, que Chrome ne laisse pas émuler (`Emulation.addScreen` n'existe qu'en headless, et `setDeviceMetricsOverride` donnerait un écran sans barre des tâches) | `--screen-info` (headless) |
| Fenêtre | tirée, dans la zone de travail de l'écran | `--window-position`, `--window-size` (avec `no_viewport=True` en fenêtré, les pages la suivent) |
| Langues | de la machine, de l'IP du proxy, ou `locale="de-DE"` (complétée comme Chrome : `de-DE, de, en-US, en`) | `--lang`, `--accept-lang` : `navigator.language(s)`, `Intl`, `Accept-Language`, workers compris |
| Fuseau horaire | de la machine, de l'IP du proxy (`fingerprint.locate()` interroge ipapi.co puis ipinfo.io à travers le proxy, ou l'API d'IPinfo ou le service web de MaxMind avec un jeton ou un compte : voir plus bas), ou `timezone="Europe/Berlin"` | `Emulation.setTimezoneOverride` dans chaque contexte sans `timezone_id` : pages, iframes, workers, service workers, shared workers |
| Nombre de cœurs | tiré | `Emulation.setHardwareConcurrencyOverride`, avant le premier script des pages, iframes, popups et de tous les workers |

Les cœurs et le fuseau passent au driver par `--stealthwright-hardware-concurrency=N` et
`--stealthwright-timezone=…`, retirés de la ligne de commande avant le lancement. Les shared workers,
que Playwright laisse filer, reçoivent les mêmes surcharges que les pages (cœurs, fuseau, user agent et
Client Hints en headless) avant leur premier script.

`launch_options(fp, headless=..., args=[...], **options)` renvoie les options de `launch()` ou de
`launch_persistent_context()` ; `headless` vaut par défaut le mode pour lequel l'empreinte a été
tirée, et les `args` passés viennent après ceux de l'empreinte et l'emportent. `launch_args(fp)` ne
renvoie que les arguments. `fp.dumps()` et `fingerprint.loads()` gardent une empreinte, pour la
remontrer avec le même profil. `fingerprint.machine()` donne le relevé de la sonde
(`machine(refresh=True)` le refait).

**Localisation par IPinfo.** `fingerprint.locate()` cherche où sort l'IP du proxy. Sans jeton, il
lance un navigateur comme celui à venir et lit les pages gratuites d'ipapi.co puis d'ipinfo.io. Avec
un jeton IPinfo (`locate(proxy, token="...")`, `generate(proxy=..., ipinfo_token="...")`, ou la
variable d'environnement `IPINFO_TOKEN`), il interroge l'API d'IPinfo avec sa bibliothèque officielle,
`stealthwright.ipinfo`, à travers le même proxy (identifiants compris ; un proxy SOCKS5 résout le DNS
de son côté, comme Chrome) : sans navigateur, plus rapide, et sans les limites des pages gratuites.
Le pays donne les langues, l'API le fuseau. `stealthwright.ipinfo` est la bibliothèque d'IPinfo
entière (`getHandler`, `Handler`, `AsyncHandler`, `HandlerLite`...), utilisable aussi directement ;
elle demande l'extra `ipinfo`.

**Localisation par MaxMind.** Avec un compte MaxMind (`locate(proxy, maxmind=(account_id,
"license_key"))`, `generate(proxy=..., maxmind=(...))`, ou les variables `MAXMIND_ACCOUNT_ID` et
`MAXMIND_LICENSE_KEY`), `locate()` interroge de la même façon le service web de MaxMind (point
d'accès City, adresse `me`) avec sa bibliothèque officielle, `stealthwright.geoip2`, à travers le
proxy. Par défaut c'est le service GeoLite, gratuit (`geolite.info`) ; `maxmind_host="geoip.maxmind.com"`
(ou `MAXMIND_HOST`) choisit le service GeoIP2 payant. Un jeton ou un compte passé en argument passe
avant ceux de l'environnement, et IPinfo avant MaxMind. `stealthwright.geoip2` est la bibliothèque
GeoIP2 entière, utilisable aussi directement : `webservice.Client` / `AsyncClient`, et
`database.Reader` pour une base locale GeoLite2 / GeoIP2 (`.mmdb`) ; elle demande l'extra `geoip2`.

## Requêtes HTTP du navigateur (curl_cffi)

`stealthwright.http` envoie des requêtes HTTP qu'un site ne distingue pas de celles du navigateur. Il
s'appuie sur [curl_cffi](https://github.com/lexiforest/curl_cffi) (MIT, lexiforest), une interface Python à
curl-impersonate, qui donne aux requêtes l'empreinte TLS et HTTP/2 d'un vrai Chrome. curl_cffi est une
dépendance (extra `http`, depuis PyPI), et non une copie : sa bibliothèque native est compilée pour
chaque plateforme. Usage typique : passer un défi Cloudflare dans le navigateur, puis interroger une API
du site à la vitesse de requêtes HTTP, avec la même identité et le même `cf_clearance`.

```py
from stealthwright.http import Session

page.goto("https://site.example/")                     # le navigateur passe le défi
with Session(context) as http:                         # proxy=... : le même que le navigateur
    page_html = http.get("https://site.example/liste").text                  # comme un lien tapé
    items = http.get("https://site.example/api/items", mode="fetch",
                     referer="https://site.example/liste").json()            # comme un fetch()
    http.post("https://site.example/api/vote", json={"id": 3}, referer="https://site.example/liste")
```

| Élément | Comme le navigateur |
| --- | --- |
| TLS et HTTP/2 | La cible curl_cffi la plus récente qui ne dépasse pas la version de Chrome (`chrome154` pour Chrome 158). Mesuré sur tls.peet.ws : même JA4, même empreinte HTTP/2 (akamai) que Chrome 158. Le JA3 change à chaque connexion, chez Chrome comme chez curl. |
| HTTP/3 | Comme Chrome : HTTP/2 à la première visite. Quand une origine annonce `h3` dans `Alt-Svc` (sur son port, un autre port ou un autre hôte ; durée `ma` respectée, `clear` compris), la requête suivante reste sur la connexion ouverte pendant qu'une poignée de main QUIC se fait en arrière-plan, sans requête, comme la tâche QUIC de Chrome ; les requêtes passent ensuite sur cette connexion QUIC. Aucune requête n'attend QUIC : un UDP bloqué ou une origine sans serveur QUIC ne retarde rien, la poignée de main échoue en arrière-plan et l'origine reste en TCP 5 minutes, puis 10, 20... comme dans Chrome. La poignée de main est celle de Chrome (premier numéro de paquet 1, pas d'identifiant de connexion client, 8 octets côté serveur ; curl donne 0 et 20 octets). Mesuré sur fp.impersonate.pro : même empreinte QUIC, même perk normalisé, même JA3N que Chrome 158, et la requête HTTP/3 part bien sur la connexion de la poignée de main. Quand QUIC a déjà marché pour une origine mais que sa connexion s'est fermée, la requête suivante lance une nouvelle poignée de main QUIC et, 1,5 fois la durée de la dernière poignée de main plus tard (au plus 1 s), une connexion TCP en parallèle : la première établie porte la requête, comme la course QUIC/TCP de Chrome (qui retarde sa tâche TCP de 1,5 fois le RTT QUIC). Un QUIC qui ne répond plus ne retarde donc la requête que de ce délai. Pas de QUIC derrière un proxy, comme dans Chrome. `http3=False` le coupe. |
| En-têtes | User agent, Client Hints, `Accept` et `Accept-Language`, lus une fois dans le contexte (une page ouverte puis fermée sur une adresse servie par le navigateur lui-même) ou repris d'une empreinte `stealthwright.fingerprint` (`Session(fingerprint=fp)`). |
| Ordre et valeurs des en-têtes | Ceux de Chrome, relevés sur ses trames HTTP/2, pour une navigation (lien, URL tapée, formulaire) et pour un `fetch()`. `Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest`, `Sec-Fetch-User`, `Referer` (strict-origin-when-cross-origin), `Origin`, `Priority` et `Content-Type` sont calculés comme Chrome les donne. curl-impersonate imposerait son propre ordre (cookie après `priority`, `cache-control: max-age=0` ajouté) : l'ordre de Chrome lui est passé à chaque requête. En HTTP/1.1 (`http://`, ou un serveur HTTPS sans HTTP/2), `Connection: keep-alive` suit `Host` et `Priority` n'est pas envoyé, comme chez Chrome ; en `http://`, pas de proposition `h2c`. |
| Cache HTTP | Un cache privé comme celui de Chrome (RFC 9111), avec ses clés (partition réseau : site de la page, ou de l'URL pour une navigation, marquée si elle vient d'un autre site ; puis l'URL), en mémoire ou sur disque dans le format même de Chrome (voir ci-dessous) : une réponse fraîche (`max-age`, `Expires`, ou 10 % de l'âge de `Last-Modified`) est resservie sans requête, une réponse périmée est revalidée par `If-None-Match` / `If-Modified-Since` (placés après `Cookie`, comme Chrome) et un 304 met à jour ses en-têtes. Dans la fenêtre `stale-while-revalidate`, la réponse périmée est servie tout de suite et revalidée en arrière-plan, comme dans Chrome (`response.stale`). `Vary`, `no-store`, `no-cache` et l'invalidation après un POST/PUT/DELETE sont respectés, et le cache ne garde pas les `Set-Cookie`. `cache=` reprend les modes de `fetch()` (`"no-cache"` pour un rechargement, `"reload"`, `"no-store"`, `"force-cache"`), avec les en-têtes que Chrome ajoute (`Cache-Control: max-age=0`, ou `Pragma` et `Cache-Control: no-cache` en tête). `response.from_cache` et `response.revalidated` le disent. `Session(cache=False)` le coupe, et un `HttpCache()` peut servir plusieurs sessions. |
| Cache sur disque | `cache="dossier"` ou `HttpCache("dossier")` écrit le cache dans le format de Chrome (`stealthwright.chrome_cache`) : le cache à blocs de Windows (`index`, `data_0` à `data_3`, `f_xxxxxx` au-delà de 16 Ko) ou le cache « simple » de Linux et macOS (un fichier par entrée), celui que Chrome utilise sur le système, ou celui déjà présent dans le dossier. Chaque entrée a la clé de Chrome, la réponse sérialisée comme Chrome (`net::HttpResponseInfo` : dates, en-têtes, empreinte `Vary` SHA-256, adresse, ALPN) et le corps. `HttpCache.for_profile(user_data_dir)` ouvre le cache d'un profil (celui de `launch_persistent_context`) : la session sert ce que le navigateur a mis en cache (corps gzip, brotli ou zstd décodés) et le navigateur sert ce que la session a mis en cache, vérifié dans les deux sens en HTTP et en HTTPS (DevTools : `fromDiskCache`). Chrome doit être fermé pour écrire ; pendant qu'il tourne, la session garde ses nouvelles réponses en mémoire et les écrit à sa fermeture ou à `cache.flush()` si le navigateur s'est fermé entre-temps. Le corps est écrit décodé (sans `Content-Encoding`, `Content-Length` ajusté), ce que Chrome sert tel quel. Une entrée HTTPS garde aussi, comme celles de Chrome, la chaîne de certificats du serveur et l'état de la connexion (version TLS ou QUIC, suite de chiffrement), relevés à chaque nouvelle connexion (`CURLOPT_CERTINFO`) et gardés par origine pour les connexions réutilisées. Lire une entrée compte comme un usage, comme dans Chrome : le cache à blocs augmente son compteur et la remonte en tête de sa liste d'éviction (entrées utilisées une fois, puis souvent dès la dixième), le cache simple met à jour les dates de son fichier. `HttpCache(dossier, max_disk_bytes=…)` évince au-delà de cette taille avec les règles de Chrome : pour le cache à blocs, celles de son éviction « V2 » (à partir de la taille maximale, jusqu'à 1 Mo en dessous ; d'abord la liste dont la plus ancienne entrée a dépassé son âge cible, 7 jours doublés à chaque liste, sinon la liste la plus longue rapportée à sa part ; 20 entrées par passe ; une entrée évincée perd ses données mais reste en tombe dans la liste des supprimées, qui est réduite comme le fait Chrome, et revit si elle est réécrite) ; pour le cache simple, celles de son index (à partir de 95 % de la taille, jusqu'à 90 %, les fichiers au plus haut score âge × taille d'abord). Par défaut rien n'est évincé, ce qui laisse le cache d'un profil au Chrome qui le possède. Une requête `Range` part avec `Accept-Encoding: identity`, `Range` puis `If-Range` en dernier comme Chrome. Une entrée complète et fraîche la sert (un 206 découpé dedans). Les réponses 206 sont stockées comme Chrome les stocke, en entrées « sparse » : dans le cache à blocs, une entrée parente (en-têtes du 206, carte de ses enfants) et des entrées enfants de 1 Mo (`Range_<clé>:…`, carte des blocs de 1 Ko), dans le cache simple un fichier `_s` de plages ; en mémoire, les morceaux reçus. Une requête suivante prend dans le cache ce qu'il a et ne demande au réseau que les trous, dans l'ordre et avec les en-têtes de Chrome (premier segment validé par `If-None-Match` / `If-Modified-Since`, trous suivants par `If-Range`, tout redemandé si la ressource a changé) ; vérifié en comparant les requêtes de la session et celles de Chrome sur les mêmes scénarios, et Chrome sert sans requête les entrées sparse que la session a écrites. |
| Cookies | Ceux du contexte, dans les deux sens. Un cookie du navigateur part avec les requêtes, un `Set-Cookie` reçu (ou une suppression) arrive dans le navigateur. Sans contexte, ils restent dans `session.cookies`. |
| Redirections | Suivies une à une comme Chrome : 303 (et 301/302 après un POST) en GET, 307/308 gardent méthode et corps, cookies relus à chaque étape, au plus 20. `response.history` les garde. |
| Débit | `rate_limit=` limite le nombre de requêtes par hôte avec PyrateLimiter (`stealthwright.pyrate_limiter`, voir ci-dessous) ; une requête de trop attend son tour. Seules comptent les requêtes qui partent sur le réseau : une réponse servie par le cache ne compte pas, une redirection, une revalidation ou une requête `page=` comptent. Une revalidation d'arrière-plan (`stale-while-revalidate`) n'attend pas : sans tour libre, elle est laissée pour la requête suivante. |

`mode` vaut `"navigate"` par défaut pour GET, `"fetch"` pour les autres méthodes. `referer` est la page
d'où part la requête (`None` : une URL tapée). Les en-têtes passés dans `headers=` remplacent ceux de
même nom, et les autres se placent où Chrome met ceux d'une page. Les autres options vont à la
`Session` de curl_cffi (`timeout`, `verify`...), dont l'objet est accessible dans `session.curl`
(et `session.quic` pour les connexions HTTP/3). `session.wait()` attend la fin du travail
d'arrière-plan (revalidations, poignées de main QUIC). Pour l'API asynchrone :
`async with await AsyncSession.create(context) as http`.

**Limiter le débit.** `rate_limit=` prend un `Rate` de PyrateLimiter, ou une liste de `Rate`, et
chaque hôte a alors son propre compte. Il prend aussi un `Limiter` déjà construit, interrogé avec
l'hôte comme nom : un compte commun, des buckets SQLite, Redis ou Postgres partagés entre processus,
etc. Un `Limiter` passé ainsi reste à son propriétaire, qui le ferme ; celui que la session construit
est fermé avec elle.

```py
from stealthwright.pyrate_limiter import Duration, Rate

with Session(context, rate_limit=[Rate(5, Duration.SECOND), Rate(200, Duration.MINUTE)]) as http:
    for item in items:
        http.get(f"https://site.example/api/items/{item}", mode="fetch")   # au plus 5/s et 200/min
```

`stealthwright.pyrate_limiter` est la bibliothèque PyrateLimiter entière, utilisable aussi
directement (`Limiter`, buckets, décorateur `as_decorator`, `limiter_factory`...). Son cœur n'utilise
que la bibliothèque standard : elle est toujours là, sans extra. Ses buckets Redis, Postgres et le
verrou de fichier SQLite demandent `redis`, `psycopg[pool]` et `filelock`, à installer soi-même, comme
les modules de `extras` (requests, aiohttp, httpx).

Le cache et les connexions de la `Session` sont les siens : ceux de Chrome vivent dans son processus
réseau, qu'aucun autre programme ne peut emprunter. Pour qu'une requête parte vraiment du
navigateur, avec son cache, ses connexions (HTTP/3 compris) et ses cookies, `page=` l'envoie par
`fetch()` depuis une page du contexte :

```py
data = http.get("https://site.example/api/items", page=page).json()   # BrowserResponse
```

Le `fetch()` tourne dans le monde isolé : les scripts de la page ne le voient pas (ni leurs propres
surcharges de `fetch`, ni le Resource Timing). L'origine de la page et CORS s'appliquent : pour une
autre origine, le serveur doit l'autoriser, et la réponse ne montre que les en-têtes que CORS expose
(jamais `Set-Cookie`). Seul le mode `fetch` est possible ainsi.

Mesuré sur la page de défi Cloudflare de scrapingcourse.com (`experiments/http_clearance.py`) :
curl_cffi seul reçoit le défi (403). Une fois le défi passé par le navigateur, la `Session` du contexte
obtient la page (200), en navigation comme en `fetch`. La même `Session` sans les cookies reçoit de
nouveau le défi.

Avec un proxy `socks5://` ou `socks4://`, c'est le proxy qui résout les noms, comme dans Chrome : le
DNS de la machine ne voit pas les sites visités.

## Pool de proxys (mubeng)

`stealthwright.proxies` garde les proxys d'une liste qui répondent et en donne un à chaque contexte.
La vérification est faite par [mubeng](https://github.com/mubeng/mubeng) (Apache-2.0, Dwi Siswanto),
un exécutable Go dont les sources sont dans `vendor/mubeng`. Le constructeur le compile pour la
plateforme de la roue (Windows, Linux ou macOS) et l'y met, avec les licences de ses modules Go. Il faut
donc [Go](https://go.dev/dl/) pour construire la roue, pas pour s'en servir ; `--no-mubeng` s'en passe.
`mubeng=` puis `STEALTHWRIGHT_MUBENG` passent avant celui de la roue, et le `PATH` après.

```py
from stealthwright.proxies import ProxyPool

pool = ProxyPool.from_file("proxies.txt")          # une URL par ligne : http://user:pass@hote:port
pool.check(countries=["DE", "FR"], timeout=15)     # garde ceux qui répondent, dans ces pays
proxy = pool.next()                                # à tour de rôle, ou method="random"
context = browser.new_context(**proxy.context_options())     # le proxy et son fuseau horaire
pool.remove(proxy)                                 # s'il ne marche plus
```

`check()` interroge ipinfo.io à travers chaque proxy et note son IP, son pays, sa ville, son fuseau, son
opérateur et son temps de réponse. `proxy.settings` est l'option `proxy` de `launch()`, de
`stealthwright.http.Session` et de `fingerprint.generate()`. La rotation se fait par contexte : un
visiteur qui change d'adresse à chaque requête n'a rien d'un visiteur.

- **Le serveur rotatif de mubeng (`-a`) n'est pas utilisé.** Il déchiffre le HTTPS et le renvoie avec le
  TLS de Go, sans vérifier les certificats, et ajoute `X-Forwarded-For`. Le site ne verrait plus
  Chrome. Ici le navigateur se connecte lui-même au proxy.
- **Un processus mubeng par proxy.** Ses vérifications parallèles partagent un client HTTP et un
  résultat : un proxy pourrait recevoir l'adresse d'un autre.
- **Secrets.** Les identifiants passent par un fichier temporaire privé, pas par la ligne de commande.
  Une URL avec `{{NOM}}` est refusée et mubeng ne reçoit pas l'environnement : il y remplacerait
  `{{NOM}}` par une variable.
- **Un proxy qui répond n'est pas un proxy sûr.** mubeng ne vérifie pas le certificat d'ipinfo.io : un
  proxy malveillant peut mentir sur son pays.
- **Dépendances mises à jour.** Celles d'origine et Go 1.27.4 avaient 11 vulnérabilités connues qui
  touchaient mubeng, surtout des dénis de service. `go.mod` impose ici Go 1.27.5 et des versions
  corrigées : `govulncheck` n'en signale plus aucune (2026-12-14, détail dans
  `vendor/mubeng/VENDORED.md`).
- Chromium ne gère pas les identifiants d'un proxy SOCKS5.

## File de tâches navigateur (huey)

`stealthwright.tasks` fait tourner des tâches de navigateur dans une file
[huey](https://github.com/coleifer/huey) (MIT, Charles Leifer), copiée dans la roue sous le nom
`stealthwright.huey`. Une tâche est mise en file (SQLite, Redis, Postgres, fichiers ou mémoire), puis
un consumer la fait tourner dans un de ses workers. Huey gère les reprises, les priorités, les tâches
planifiées et périodiques (`crontab`), les verrous et les résultats.

```py
from stealthwright.huey import SqliteHuey
from stealthwright.tasks import browser_task

huey = SqliteHuey(filename="jobs.db")

@browser_task(huey, launch={"channel": "chrome"}, new_context={"locale": "de-DE"}, retries=2)
def title(page, url):
    page.goto(url)
    return page.title()

result = title("https://example.com/")        # mis en file : l'appelant ne passe pas la page
print(result(blocking=True))
```

```sh
python -m stealthwright.huey.bin.huey_consumer jobs.huey -w 4     # 4 workers (threads)
```

Comme l'API synchrone, un navigateur est lié à son thread : chaque worker lance le sien à sa
première tâche (`browser_type`, `launch=`) et le ferme quand le consumer s'arrête (les hooks
`on_shutdown` de huey tournent dans chaque worker). Un navigateur fermé ou planté est relancé à la
tâche suivante. Chaque tâche reçoit une page neuve dans un contexte neuf (`new_context=`), fermé après
elle : rien ne passe d'une tâche à l'autre. Les autres arguments vont à `huey.task()` : `retries`,
`retry_delay`, `priority`, `expires`, `timeout`, `context`, `name`... Les workers threads et processus
conviennent ; pas les workers greenlet, l'API synchrone ayant sa propre boucle. En mode immédiat
(`huey.immediate = True`), la tâche tourne dans le thread de l'appelant, qui garde son navigateur
jusqu'à `stealthwright.tasks.close()`. `stealthwright.tasks.browser()` donne le navigateur du thread.

`stealthwright.huey` est huey entier (API, consumer, `contrib`), utilisable aussi directement. Son
cœur n'utilise que la bibliothèque standard : il est toujours là, sans extra. Redis, Postgres,
`CySqliteHuey`, les statistiques et `contrib.mini` demandent `redis`, `psycopg`, `cysqlite`, `peewee`
et `gevent`, à installer soi-même. Pour Django, l'application est `stealthwright.huey.contrib.djhuey`.

## Planification de tâches navigateur (APScheduler)

`stealthwright.schedules.BrowserJobExecutor` fait tourner des tâches de navigateur planifiées par
[APScheduler](https://github.com/agronholm/apscheduler) 3.11.3 (MIT, Alex Grönholm), la dernière
version stable, copiée dans la roue sous le nom `stealthwright.apscheduler` (extra `apscheduler`).
APScheduler déclenche les tâches par cron, intervalle, date ou intervalle calendaire. Il les garde en
mémoire ou dans une base (SQLAlchemy, MongoDB, Redis...).

```py
from stealthwright.apscheduler.schedulers.blocking import BlockingScheduler
from stealthwright.schedules import BrowserJobExecutor, browser_job

@browser_job
def title(page, url):
    page.goto(url)
    print(page.title())

scheduler = BlockingScheduler(executors={"browser": BrowserJobExecutor(launch={"channel": "chrome"}, workers=2)},
                              job_defaults={"misfire_grace_time": 60})
scheduler.add_job(title, "cron", minute="*/15", args=["https://example.com/"], executor="browser")
scheduler.start()
```

La fonction reçoit une page neuve, avant ses propres arguments, dans un contexte neuf (`new_context=`)
fermé après elle. `workers` dit combien de tâches tournent à la fois, chacune avec son navigateur
(`browser_type`, `launch=`). L'exécuteur a ses propres threads, car l'API synchrone est liée à son
thread : ils vivent autant que lui, lancent leur navigateur à leur première tâche et le ferment à
l'arrêt du scheduler (`shutdown()`). Les tâches déjà soumises passent avant. Le résultat ou
l'exception de la tâche revient à APScheduler (événements `EVENT_JOB_EXECUTED` / `EVENT_JOB_ERROR`).

Deux points propres à APScheduler :
- Il vérifie les arguments d'une tâche contre sa fonction dès `add_job`. `@browser_job` lui dit que la
  page n'en fait pas partie : la fonction reste la même, seule sa signature (`__signature__`) est
  donnée sans la page.
- Une tâche qui démarre plus de `misfire_grace_time` après son heure est sautée (« missed »), et ce
  délai vaut 1 s par défaut. Les tâches qui attendent un worker, dont les premières pendant que son
  navigateur se lance, ont besoin de plus : `job_defaults={"misfire_grace_time": 60}`, ou par tâche.

La copie fonctionne comme APScheduler installé, alias compris (`"cron"`, `"interval"`, `"threadpool"`,
`"memory"`...). Ces alias viennent des points d'entrée de son paquet installé, qu'une copie n'a pas :
le constructeur les écrit dans la copie (voir `vendor/apscheduler/VENDORED.md`).

## Firefox et WebKit

`p.firefox` et `p.webkit` sont patchés aussi ; la page de détection (`tests/pages/detect.html`) ne
les voit plus, alors qu'elle voit ceux de Playwright d'origine :

| | Playwright d'origine | stealthwright |
| --- | --- | --- |
| Firefox : coût de `console.log` | rapport d'environ 40 | environ 5 |
| Firefox : `navigator.webdriver` | `true` | `false` |
| Firefox : 400 `history.replaceState()` d'affilée | tous passent | 200 en 10 s, comme Firefox |
| Firefox : `window.open()` sans clic | ouvre une fenêtre | bloqué, comme Firefox |
| WebKit : coût de `console.log` | rapport d'environ 58 | environ 1 |
| WebKit : `navigator.webdriver` | `true` | `false` |
| WebKit hors macOS : `navigator.platform` | `Win32` avec un user agent de Mac | `MacIntel` |
| Firefox, WebKit (headless) : viewport par défaut | 1280×720 sur un écran de même taille | la fenêtre du moteur, écran plus grand |

**Firefox.** Juggler, le serveur d'automatisation de Playwright, est du JavaScript rangé dans
l'archive `omni.ja` du navigateur. Le driver la patche au lancement :

- la console : Juggler écoute chaque appel de console des pages et de leurs workers et l'envoie au
  processus parent, un message IPC par appel, avec ses arguments en objets distants. Cet écouteur
  n'est branché que tant qu'un client écoute `console`, par page et par contexte (les pages créées
  ensuite le lisent dès leur démarrage). Pendant l'écoute, les messages partent par lots (un seul
  envoi par tour de la boucle d'événements) et avec leur seul texte, comme sous Chromium, sans
  appeler de code de la page (un objet s'affiche `[object Object]`) : `console.log` coûte alors ce
  qu'il coûte sans écouteur (rapport de 5 à 12, contre 40 à 180 avec Playwright d'origine).
  `STEALTHWRIGHT_CONSOLE_ARGS=1` redonne les arguments (`message.args`), pour un coût à peine plus
  haut (rapport d'environ 10) ;
- `navigator.webdriver` : le getter C++ du Firefox de Playwright dit toujours `true`. Chaque nouvelle
  fenêtre d'une page (y compris le premier `about:blank` et les iframes) reçoit un getter qui appelle
  l'original, avec les mêmes contrôles du receveur et les mêmes erreurs, puis répond `false`. Exporté
  depuis le contexte privilégié, il a l'air natif : nom `get webdriver`, longueur, `toString`, pile
  d'erreur sans frame de Juggler ;
- les préférences : `playwright.cfg`, lu par Firefox à son démarrage, coupe la limite de navigations
  (rebrowser-bot-detector : `ipcFloodingProtection`), le bloqueur de popups et le refus de verrouiller
  l'orientation de l'écran. Ces trois lignes sont retirées : Firefox reprend ses valeurs par défaut.
  `evaluate` de Playwright compte comme un geste de l'utilisateur, il ouvre donc toujours des popups.

L'installation partagée du navigateur n'est pas modifiée (Playwright d'origine s'en sert toujours).
Au premier lancement de chaque build de Firefox, le driver en fait une copie à côté
(`ms-playwright/firefox-<révision>/stealthwright-<clé>/`), faite de liens physiques : mêmes fichiers,
pas d'espace disque, sauf `omni.ja` et `playwright.cfg` réécrits (environ une demi-seconde). La clé
couvre les patchs et les fichiers d'origine ; une copie périmée est supprimée, et `playwright install` supprime la copie avec
la révision. Chaque patch de Juggler doit trouver son texte exactement une fois, sinon le lancement
échoue avec le nom du fichier : un build de Firefox non prévu n'est jamais lancé à moitié patché. Un
`executable_path` donné à la main n'est pas patché.

**WebKit.** Le navigateur est du code natif, rien n'y est en JavaScript :

- la console : le domaine `Console`, activé par Playwright dès le départ, rend `console.log` environ
  quarante fois plus cher. Il n'est activé que tant qu'un client écoute `console`, sur la page, ses
  frames et ses workers. Activé plus tard sur une session, il renvoie les messages qu'il a gardés : ils
  arrivent avant sa réponse et sont ignorés ; une nouvelle session (autre processus après une
  navigation) les garde, comme Playwright. Les messages ont leurs arguments, comme dans Playwright ;
- les erreurs de page : Playwright les lit dans le domaine `Console`, et le débogueur de ce WebKit ne
  s'arrête jamais sur une exception (la voie de Chromium est fermée). Le script d'amorçage, exécuté
  dans chaque nouveau document avant ses scripts, écoute `error` et `unhandledrejection` avec les
  fonctions du document telles qu'elles sont avant tout script de la page (getters d'`ErrorEvent` et
  de `PromiseRejectionEvent`, `Error.isError`, propriétés de données propres à l'erreur et aux
  prototypes d'erreur natifs) : aucun code de la page n'est appelé, ni getter ni piège de Proxy. Il
  envoie l'erreur au driver par un binding à lui, dont il prend et supprime aussitôt la globale. Une
  erreur coûte un appel natif ; le driver l'ignore tant que personne n'écoute `pageerror`, et
  reconstruit sinon la même erreur que Playwright (nom, message, pile `at f (url:ligne:colonne)`) ;
- `navigator.webdriver` : `Playwright.exe` (Windows) marque chaque page comme contrôlée par
  l'automatisation (`WKPageSetControlledByAutomation(page, true)`), et aucune commande du protocole ne
  le change. Le driver lance une copie de l'installation en liens physiques, comme pour Firefox, dont
  `Playwright.exe` importe `WKPageSetAddsVisitedLinks` à la place (même signature, `true` est sa
  valeur par défaut) : `navigator.webdriver` est le `false` natif du navigateur. Ailleurs, ou avec un
  `executable_path`, le script d'amorçage pose un getter qui répond `false` quand le natif répond
  `true` : une fonction liée (`bind`), que JavaScriptCore affiche comme du code natif avec le nom de sa
  cible, avec le nom et la longueur du getter d'origine ;
- `navigator.platform` : hors macOS, l'user agent du WebKit de Playwright est celui de Safari sur Mac,
  et la plateforme disait `Win32` ; avec un user agent de Mac, elle dit `MacIntel` (`Page.overridePlatform`).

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

La console et les erreurs des **service workers** sont relevées de la même façon, tant qu'un écouteur
du contexte (`context.on("console")`, `context.on("weberror")`) est branché : les messages arrivent
au contexte, et aussi aux pages de leur portée (comme dans Playwright) ; une erreur arrive en
`weberror` avec `page` à `None`.

`STEALTHWRIGHT_CONSOLE_ARGS=1` donne aux messages de console leurs arguments (`message.args`, et un
texte où un objet s'affiche `{a: 1}` au lieu de `[object Object]`) : le domaine `Runtime` est alors
activé, pendant qu'un écouteur `console` est branché, sur une session CDP à part, sans rien d'autre
de Playwright. Les pages, workers dédiés et service workers sont couverts, mais pas les mondes isolés
du driver. C'est le coût mesurable de Playwright d'origine (un `console.log` environ 6 fois plus cher
qu'avec le domaine `Console`) : à n'activer que si les arguments servent.

`page.set_content()` ne dépend plus de la console : Playwright attendait un `console.debug()` de la
page pour savoir que le document était ouvert, qui ne vient pas quand la console est coupée (le
délai expirait). Le document est écrit ouvert, son cycle de vie remis à zéro, puis il est fermé.

Une fonction exposée (`expose_function`, `expose_binding`) peut être appelée dès le début du document,
y compris depuis un script d'init ou un `<script>` du `<head>` : tant que le driver n'a pas installé le
binding dans le nouveau document, les appels attendent dans la page et partent dès qu'il l'a fait. La
promesse renvoyée se résout normalement.

## Limites

- Par défaut, les messages de console de Chromium et de Firefox n'ont que leur texte : `message.args`
  est vide, et un objet s'affiche `[object Object]`. Le domaine `Console` ne donne rien de plus, et
  `Runtime` se mesure (voir `STEALTHWRIGHT_CONSOLE_ARGS=1`, plus haut). WebKit les a toujours.
- Les erreurs de page sont lues par le débogueur, avec un écouteur `pageerror` : comme avec le
  domaine `Runtime` de Playwright d'origine, un getter `name` défini sur l'erreur elle-même, ou un
  getter `stack` défini dans son prototype, est appelé, ce que la page peut voir. Les getters
  `stack` et `message` propres à l'erreur, `toString` et les Proxy ne sont pas appelés ; sans
  écouteur, rien ne l'est.
- `STEALTHWRIGHT_KEEP_HEADLESS_USER_AGENT=1` garde l'user agent `HeadlessChrome` d'origine, et
  `STEALTHWRIGHT_KEEP_HEADLESS_SCREEN=1` l'écran, la fenêtre et le viewport 1280×720 de Playwright.
- En headless, sans viewport explicite, les pages font la taille de la fenêtre (Chromium 1902×936
  sous Windows ; Firefox et WebKit prennent la fenêtre par défaut de leur moteur, par exemple
  1280×683 sur un écran 1366×768 et 1136×548 sur 1920×1080), et les captures d'écran aussi (barres de
  défilement exclues). Un viewport de 1280×720 sur un écran de même taille est justement ce que les
  détecteurs repèrent ; passer `viewport=` pour une autre taille. (WebKit en headless sous Linux
  remplit un écran 1024×768 : la fenêtre égale l'écran, moins marqué que 1280×720 mais sans contrôle
  de la taille de l'écran côté WebKit.)
- Sans Google Chrome installé (ou avec `channel="chromium"`), le Chromium de Playwright n'a pas la
  marque « Google Chrome » ni Widevine : rebrowser-bot-detector le signale (`useragent`). Installer
  Chrome (`stealthwright install chrome`).
- Le stockage des iframes tierces est partitionné, comme dans Chrome : contrairement à Playwright, une
  iframe d'un autre site ne partage pas le stockage qu'elle aurait en page principale.
- Media Router actif : une page qui utilise Cast ou la Presentation API peut déclencher la recherche
  d'appareils sur le réseau local, comme dans un Chrome normal (le couper se voit : c'est ce que
  Fingerprint détectait).
- `stealthwright.fingerprint` relève l'écran réel sous Windows et sous Linux (X11, XWayland : écran
  principal XRandR, zone de travail `_NET_WORKAREA`, échelle `Xft.dpi`). Le relevé macOS
  (CoreGraphics et AppKit) n'a pas été essayé sur un Mac ; s'il échoue, l'écran est tiré.
- `stealthwright.http` : une `Session` sans `page=` a ses propres connexions (celles de Chrome
  ne sont pas accessibles hors du navigateur). Le cache d'un profil ne se partage pas pendant que
  Chrome tourne : sous Windows, Chrome ouvre les fichiers de son cache pour lui seul (ni lecture
  ni écriture possibles), et ailleurs il garde l'index en mémoire (lecture seulement) ; pour une
  requête avec le cache du navigateur pendant qu'il tourne, `page=`. Les entrées HTTPS n'ont pas le
  groupe d'échange de clés ni l'algorithme de signature (curl ne les donne pas avec BoringSSL), ni
  les alias DNS. Une entrée sparse est servie depuis le cache tant que ses morceaux couvrent la
  plage ; Chrome n'écrit pas non plus un 206 sans validateur fort, avec `Content-Encoding` ou sans
  longueur totale, et la session pas davantage. L'éviction suit les règles de Chrome sur la taille
  donnée par `max_disk_bytes`, mais Chrome, lui, calcule sa taille maximale d'après l'espace libre du
  disque : passer la sienne pour qu'ils évincent au même moment. La poignée de main d'arrière-plan passe par un
  callback curl que curl_cffi ne gère pas lui-même (posé directement sur le handle). Avec l'API
  asynchrone sous Windows, curl_cffi fait tourner ses sockets dans un thread (Playwright a besoin de
  la boucle Proactor).
- Firefox et WebKit : seuls la console, les erreurs de page, `navigator.webdriver`, les préférences
  de Firefox, le viewport par défaut et la plateforme de WebKit sont traités. Sous WebKit, un écouteur
  `console` coûte encore pendant qu'il est branché (domaine `Console`), et `window.open()` sans clic
  ouvre une fenêtre (rebrowser-bot-detector le signale en jaune) : le réglage est
  `JavaScriptCanOpenWindowsAutomatically`, qui vit dans `WebKit2.dll` (le gros fichier partagé par
  liens physiques), pas dans `Playwright.exe` — la bascule d'import qui corrige `webdriver` n'a donc
  pas d'équivalent ici, et réécrire `window.open` en JS se verrait. Hors Windows, le getter
  `webdriver` de WebKit est celui du script d'amorçage : appelé sur un autre objet que `navigator`, il
  répond `false` au lieu de lever une `TypeError`. WebKit hors macOS reste un navigateur rare, ce
  qu'aucun patch ne change : moteur de Safari avec les polices, le GPU et l'écran de Windows ou de
  Linux sous un user agent de Mac. Pour la discrétion, préférer Chrome, puis Firefox. Vérifié sous
  Windows (Firefox 162, WebKit 2405) et sous Linux (WSL Ubuntu : Chromium et Firefox ; WebKit y
  demande des bibliothèques système, `install-deps`, non installées). La copie de Firefox sous macOS
  (`Nightly.app`, dont la signature couvre `omni.ja`) n'a pas été essayée.
- L'émulation du focus (`Emulation.setFocusEmulationEnabled`) est conservée.

## Tests

```sh
uv venv .venv-test
uv pip install --python .venv-test pytest pytest-timeout playwright==1.66.0 apify_fingerprint_datapoints curl_cffi "requests[socks]" cachetools aiohttp maxminddb tzlocal dist/stealthwright-*.whl
.venv-test/Scripts/python -m pytest          # STEALTHWRIGHT_TEST_HEADED=1 pour voir le navigateur
```

pytest-timeout arrête un test après 60 s, mais ne surveille pas la fin de Python après les tests : si
elle dure plus de 2 minutes (`STEALTHWRIGHT_TEST_EXIT_WATCHDOG`, en secondes, 0 pour l'enlever), les
piles de tous les threads sont écrites et le processus s'arrête.

`tests/test_stealth.py` sert une page de détection locale (`tests/pages/detect.html`) et vérifie
d'abord qu'elle détecte bien Playwright d'origine, puis qu'elle ne détecte pas stealthwright.
Sur Chrome 158, l'ancienne sonde de `Runtime.enable` (un getter sur `Error.stack`, lu par le
sérialiseur de DevTools) ne se déclenche plus. La page mesure plutôt le coût de `console.log` : avec
`Runtime` activé, chaque appel est sérialisé pour DevTools et coûte environ 15 fois plus cher,
rapporté à un calcul de référence. Mesuré : rapport d'environ 55 avec Playwright d'origine et
d'environ 3 avec stealthwright.

`tests/test_browsers.py` fait de même pour Firefox et WebKit (Playwright d'origine détecté,
stealthwright non), vérifie que le getter `webdriver` a l'air natif (premier `about:blank`, iframes),
la console seulement pendant l'écoute (pages, workers, contexte, popups, messages gardés avant
l'écoute non renvoyés ; sous Firefox, aucun coût mesurable même pendant l'écoute), les arguments avec
`STEALTHWRIGHT_CONSOLE_ARGS=1`, les erreurs de page (sans coût, mêmes getters touchés que le moteur
seul, même forme que Playwright), l'absence de globale de binding, `set_content` (aussi avec
Chromium), les limites d'un navigateur (popups sans clic, flot de navigations, verrouillage de
l'orientation), le viewport par défaut qui suit la fenêtre en headless (pas le 1280×720 signature sur
un écran de même taille), la plateforme de WebKit et les copies (liens physiques ; `omni.ja`,
`playwright.cfg` et `Playwright.exe` à part).

Sous Linux, la suite passe avec le Chromium de Playwright et Firefox
(`STEALTHWRIGHT_TEST_CHANNEL=chromium`, `-k "not webkit"`). Chrome y laisse `platformVersion` vide, y
prend sa langue d'affichage dans `LANGUAGE` (le driver la lui donne d'après `--lang`, que seul Windows
lit) et y utilise par défaut le cache simple : les tests en tiennent compte.

`tests/test_webrtc.py` lance un serveur STUN local qui répond par une adresse fixe, celle qu'il prête à
la machine. Derrière un proxy, ni Chrome ni Firefox ne doivent la donner à une page. Elle doit
réapparaître quand la protection est levée (profil qui garde WebRTC, préférence Firefox,
`STEALTHWRIGHT_ALLOW_WEBRTC_UDP=1`) : le test vérifie ainsi qu'il voit bien une fuite.

`tests/test_events.py` couvre la console, les erreurs de page (y compris que les domaines `Console` et
`Debugger` ne coûtent rien tant que personne n'écoute, et que les getters `stack` et `message` propres
à une erreur ou un Proxy ne sont pas appelés), la console et les erreurs d'un service worker, les
arguments de console avec `STEALTHWRIGHT_CONSOLE_ARGS=1` (pages, workers, service workers, rien des
mondes isolés), les fonctions exposées appelées dès le début du document et l'user agent en headless
(pages, workers, Client Hints).

Résultats du 2026-12-12 (Chrome 158, Windows), stealthwright fenêtré avec `no_viewport=True` et
headless : défis Cloudflare de scrapingcourse.com passés, leboncoin.fr (DataDome) chargé, BrowserScan
« Normal », deviceandbrowserinfo.com « You are human! », bot.sannysoft.com sans échec, Fingerprint
« Not detected », rebrowser-bot-detector entièrement vert, CreepJS 0 % « headless », en fenêtré
comme en headless (avant la correction de l'user agent des service workers, CreepJS donnait 33 % en
headless : sa section « Worker » lit l'user agent d'un service worker). Playwright d'origine est bloqué par Cloudflare et détecté partout ailleurs.
Mêmes résultats avec une empreinte browserforge appliquée par `stealthwright.fingerprint` (configs
`stealth-headless-fp` et `stealth-headed-fp`), sans incohérence relevée par CreepJS entre la page et
ses workers.

Résultats du 2026-12-13 en headless pour Firefox 162 et WebKit 2405 (configs `stealth-headless-firefox`,
`stealth-headless-webkit` et leurs `stock-`). BrowserScan : « Normal » pour stealthwright, « Robot »
pour Playwright d'origine. CreepJS : 0 % « headless » pour stealthwright, 33 % pour Playwright
d'origine. rebrowser-bot-detector :
- Firefox stealth est entièrement vert ;
- WebKit stealth n'a plus que le jaune des popups ;
- Playwright d'origine est en rouge sur `navigatorWebdriver`, `mainWorldExecution` et
  `exposeFunctionLeak`, plus `ipcFloodingProtection` sous Firefox et `platformMismatch` sous WebKit.

leboncoin.fr (DataDome) charge avec les deux navigateurs stealth, et bloque le WebKit de Playwright
d'origine (403). Les défis Cloudflare de scrapingcourse.com restent bloqués (403) avec les deux
navigateurs, stealth ou non : Cloudflare ne les laisse pas passer en headless, quand Chrome passe.

Les mêmes sites repassés depuis Linux (WSL Ubuntu, headless) : BrowserScan « Normal » pour les deux
navigateurs stealth, « Robot » pour Playwright d'origine ; leboncoin 200 partout ; Cloudflare 403
partout. **Firefox stealth y est aussi propre que sous Windows** (CreepJS 0 % « headless »,
deviceandbrowserinfo « You are human »), contre 33 % et « bot » pour le stock. **WebKit stealth sous
Linux, en revanche, cache bien `webdriver` et CDP (BrowserScan « Normal », `WebdriverTrue` et
`HeadlessChrome` à `false`) mais lit encore comme headless** sur CreepJS (33 %, comme le stock) et
sur deviceandbrowserinfo (`hasInconsistentWorkerValues` → bot) : stealthwright ne traite pas
l'empreinte headless de WebKit, et ce qui passait sous Windows ne tient pas sous Linux. Raison de plus
de préférer Chrome puis Firefox, et de ne prendre WebKit que là où il suffit.

`tests/test_fingerprint.py` vérifie la sonde (valeurs réelles), une empreinte fidèle à la machine
(user agent, Client Hints, en-têtes, GPU, mémoire, polices, écran réel en fenêtré), le fuseau et les
langues de l'IP d'un proxy, puis l'empreinte appliquée : écran, rapport de pixels et fenêtre, langues,
`Accept-Language` et en-têtes réels, fuseau et cœurs dans les pages, iframes, popups, workers, service
workers et shared workers dès leur premier script, `timezone_id` du contexte prioritaire, contexte
persistant, et l'absence des switches internes sur la ligne de commande.
`STEALTHWRIGHT_TEST_NETWORK=1` ajoute une vraie recherche de l'IP.

`tests/test_ipinfo.py` vérifie que `stealthwright.ipinfo` est bien la bibliothèque d'IPinfo (version,
licence, handlers), puis `locate()` avec un jeton sur un serveur local qui joue à la fois le proxy et
l'API : la requête passe par le proxy avec ses identifiants, porte le jeton (paramètre ou
`IPINFO_TOKEN`), et aucun navigateur n'est lancé ; ainsi que la conversion d'un proxy de `launch()`
pour requests. Avec `STEALTHWRIGHT_TEST_NETWORK=1` et `IPINFO_TOKEN`, une vraie recherche.

`tests/test_geoip2.py` vérifie que `stealthwright.geoip2` est bien la bibliothèque de MaxMind (version,
licence, modules qui s'importent entre eux dans `stealthwright` et non depuis un `geoip2` installé),
puis `locate()` avec un compte sur un serveur local qui joue le proxy et le service web : chemin
`/geoip/v2.1/city/me`, identifiants du compte et du proxy, hôte GeoLite ou GeoIP2 (paramètre ou
variables d'environnement), aucun navigateur lancé. Il vérifie aussi l'ordre IPinfo / MaxMind, et
qu'en HTTPS, comme en vrai, le client ouvre un tunnel `CONNECT` vers `geolite.info:443` par le proxy,
avec ses identifiants. Avec `STEALTHWRIGHT_TEST_NETWORK=1`, `MAXMIND_ACCOUNT_ID` et
`MAXMIND_LICENSE_KEY`, une vraie recherche.

`tests/test_proxies.py` vérifie le pool de proxys : lecture des URL et des fichiers, rotation, retrait,
`check()` avec un programme qui tient la place de mubeng (un processus par proxy, pays, identifiants
hors de la ligne de commande, environnement vide, fichier effacé), puis deux contextes du navigateur
qui passent chacun par leur proxy. Si la roue contient mubeng, un test lance le vrai, hors réseau : un proxy
local y joue ipinfo.io.

`tests/test_apscheduler.py` vérifie que `stealthwright.apscheduler` est bien APScheduler 3.11.3
(version, licence, modules qui s'importent entre eux dans `stealthwright`), que ses alias de
déclencheurs, d'exécuteurs et de stores désignent les classes de la copie (et marchent dans
`add_job`), puis `BrowserJobExecutor` sur un vrai scheduler. Il vérifie des tâches sur deux threads à
la fois avec un navigateur par thread, un contexte neuf par tâche, une exception rendue à
APScheduler, une planification par intervalle et les navigateurs fermés à l'arrêt ; ainsi que
`@browser_job`.

`tests/test_huey.py` vérifie que `stealthwright.huey` est bien huey (version, licence, modules qui
s'importent entre eux dans `stealthwright`, gabarits présents, chaînes de l'application Django
réécrites, tâche simple), puis `browser_task` : en mode immédiat, un contexte neuf par tâche et un
seul navigateur par thread, fermé par `tasks.close()` ; avec un vrai consumer à deux workers
threads, un navigateur par worker, fermé à l'arrêt du consumer.

`tests/test_pyrate_limiter.py` vérifie que `stealthwright.pyrate_limiter` est bien la bibliothèque
PyrateLimiter (version, licence, modules et `extras` qui s'importent entre eux dans `stealthwright`),
et le limiteur de `rate_limit=` : un bucket par hôte, l'attente d'un tour, les arguments refusés.
`tests/test_http.py` y ajoute `rate_limit=` sur une vraie `Session` : deux hôtes ont chacun leur
compte, la requête de trop attend, les réponses du cache ne comptent pas, un `Limiter` fourni est
interrogé par hôte (redirection comprise) et laissé ouvert ; ainsi qu'`AsyncSession`.

`tests/test_http.py` vérifie, sur un serveur local, les en-têtes d'une `Session` : les mêmes que
ceux du navigateur, dans l'ordre de Chrome (navigation, `fetch` POST, en-têtes ajoutés), en HTTP/1.1
sans proposition `h2c`. Il vérifie aussi le `Content-Type` des corps, les cookies partagés avec le
contexte dans les deux sens (ajout et suppression), les redirections (303 en GET, 307 qui garde le
corps, cookie posé en cours de route), une session sans contexte, une empreinte, et l'API asynchrone.
Sur un serveur HTTPS local limité à HTTP/1.1 (certificat de test dans `tests/certs`), il vérifie
`Connection: keep-alive` sans `Priority` ; quand l'origine annonce un HTTP/3 qui ne répond pas, que
les requêtes ne sont pas retardées et que l'origine reste en TCP ; qu'une alternative sur un autre
port reçoit bien le paquet Initial QUIC. Pour le cache : réponse fraîche resservie, revalidation par
304 et ordre des en-têtes conditionnels, modes de `fetch()`, `Vary`, invalidation après un POST,
cache partagé ou coupé, `stale-while-revalidate` (réponse immédiate, revalidation et cookies en
arrière-plan), et le travail d'arrière-plan de l'API asynchrone ; la course QUIC/TCP quand la
connexion QUIC d'une origine est perdue (synchrone et asynchrone). Le cache sur disque est vérifié
dans les deux formats de Chrome : clés (partitions, navigation intersite), relecture par une autre
session, 304 qui réécrit l'entrée, invalidation, corps de toutes tailles (blocs de 256 o à 4 Ko,
fichiers au-delà de 16 Ko), clés longues (sur plusieurs blocs ou à part), `Vary` par empreinte,
et, pour le cache à blocs, les invariants que Chrome vérifie (hachages, chaînes de l'index, listes
d'éviction et leurs compteurs, cartes d'allocation) ; la chaîne de certificats et l'état TLS des
entrées HTTPS, l'usage compté à la lecture (listes d'éviction, dates des fichiers), l'éviction avec
`max_disk_bytes` selon les règles de Chrome (âge cible des listes, tombes de la liste des supprimées et
leur réduction, résurrection, scores du cache simple, et Chrome qui rouvre le cache après), les requêtes
`Range` servies depuis une entrée complète, et les réponses 206 : mêmes requêtes que Chrome (plages,
validation, trous, ressource changée) sur six scénarios dans les deux formats, puis Chrome qui sert
sans requête les entrées sparse écrites par la session, et le même travail en mémoire. Avec un profil Chromium (`launch_persistent_context`),
la session sert les réponses que le navigateur a mises en cache, puis le navigateur relancé sert,
sans requête, celles que la session a écrites. Il
vérifie aussi `Alt-Svc`, et les requêtes `page=` (cookies et cache du navigateur, invisibles pour la
page). `STEALTHWRIGHT_TEST_NETWORK=1` compare en plus, sur tls.peet.ws, le JA4, l'empreinte HTTP/2 et
les en-têtes avec ceux du navigateur, sur fp.impersonate.pro le passage en HTTP/3 (sur la connexion de la
poignée de main d'arrière-plan) et l'empreinte QUIC, et le partage du cache avec Chrome en HTTPS
(cdn.jsdelivr.net : `Vary: Accept-Encoding`, corps brotli, certificats et état TLS comme ceux de Chrome,
`fromDiskCache` dans DevTools).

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
`stealthwright.http` dépend de curl_cffi (MIT, lexiforest), installé par l'extra `http` et non
recopié. La roue contient aussi le générateur d'empreintes de browserforge (Apache-2.0, daijro), copié sans
modification dans `vendor/browserforge` (voir `VENDORED.md`) ; sa licence est recopiée dans la roue.
De même pour la bibliothèque Python d'IPinfo (Apache-2.0, IPinfo), copiée sans modification dans
`vendor/ipinfo` (version 5.6.0, voir `VENDORED.md`) et livrée en `stealthwright.ipinfo` ; ses
dépendances (requests, cachetools, aiohttp) viennent de l'extra `ipinfo`. Et pour la bibliothèque
Python GeoIP2 de MaxMind (Apache-2.0, MaxMind), copiée sans modification dans `vendor/geoip2`
(version 5.4.0, voir `VENDORED.md`) et livrée en `stealthwright.geoip2` ; ses dépendances (requests,
aiohttp, maxminddb) viennent de l'extra `geoip2`. Et pour PyrateLimiter (MIT, vutran1710), copié sans
modification dans `vendor/pyrate_limiter` (commit `8caa30d`, après la version 4.6.0, voir
`VENDORED.md`) et livré en `stealthwright.pyrate_limiter`, sans dépendance. Et pour huey (MIT, Charles Leifer), copié
sans modification dans `vendor/huey` (version 3.5.5, voir `VENDORED.md`) et livré en
`stealthwright.huey`, sans dépendance. Et pour APScheduler (MIT, Alex Grönholm), copié
sans modification dans `vendor/apscheduler` (version 3.11.3, voir `VENDORED.md`) et livré en
`stealthwright.apscheduler` ; sa dépendance (tzlocal) vient de l'extra `apscheduler`.
