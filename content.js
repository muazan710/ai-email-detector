/* ============================================================
   Digital Softs - Email URL Security Scanner
   Content Script - Detects URLs on email provider pages
   ============================================================ */

(function() {
  "use strict";

  let detectedUrls = new Set();

  function extractUrlsFromElement(element) {
    if (!element || !element.textContent) return;

    const urlRegex = /https?:\/\/[^\s<>"']+|www\.[^\s<>"']+/gi;
    const text = element.textContent;
    let match;

    while ((match = urlRegex.exec(text)) !== null) {
      let url = match[0];
      if (url.indexOf("www.") === 0) url = "https://" + url;
      url = url.replace(/[.,;:!?)]+$/, "");
      if (url.length > 5) detectedUrls.add(url);
    }

    const links = element.querySelectorAll("a[href]");
    links.forEach(function(link) {
      const href = link.href;
      if (href.indexOf("http://") === 0 || href.indexOf("https://") === 0) {
        detectedUrls.add(href);
      }
    });
  }

  function scanPage() {
    detectedUrls.clear();
    extractUrlsFromElement(document.body);
    return Array.from(detectedUrls);
  }

  chrome.runtime.onMessage.addListener(function(request, sender, sendResponse) {
    if (request.action === "getUrls") {
      sendResponse({ urls: scanPage() });
    }
  });

  console.log("Digital Softs URL Scanner content script loaded.");
})();
