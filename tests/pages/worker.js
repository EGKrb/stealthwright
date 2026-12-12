self.workerValue = 7;
self.onmessage = (event) => self.postMessage(event.data * 2);
