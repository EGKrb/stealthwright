self.startCores = navigator.hardwareConcurrency;
self.startLanguages = navigator.languages;
self.startTimezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
self.addEventListener("install", () => self.skipWaiting());
