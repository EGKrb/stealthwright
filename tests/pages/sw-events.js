console.log("from the service worker", 7);
self.addEventListener("message", (event) => {
  if (event.data === "log")
    console.warn("asked the service worker");
  if (event.data === "throw")
    setTimeout(() => { throw new TypeError("boom in the service worker"); });
});
