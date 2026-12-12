self.startCores = navigator.hardwareConcurrency;
self.startLanguages = navigator.languages;
self.addEventListener("install", () => self.skipWaiting());
