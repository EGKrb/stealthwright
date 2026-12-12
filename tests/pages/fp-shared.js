const start = {
  cores: navigator.hardwareConcurrency,
  timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
  offset: new Date(2026, 0, 1).getTimezoneOffset(),
  languages: navigator.languages,
  userAgent: navigator.userAgent,
};
onconnect = async (event) => {
  const hints = await navigator.userAgentData.getHighEntropyValues(["platformVersion", "fullVersionList"]);
  event.ports[0].postMessage({ ...start, hints });
};
