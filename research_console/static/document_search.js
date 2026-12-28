"use strict";

// Every search, preview and case action is a server form. These enhancements
// only annotate the current page and restore keyboard focus after navigation.
(() => {
  const navigation = performance.getEntriesByType("navigation")[0];
  if (navigation?.type === "back_forward" && document.querySelector("#deliver, #review")) {
    document.body.replaceChildren();
    location.replace(location.pathname);
    return;
  }
  const delivery = document.querySelector("#deliver");
  if (delivery) {
    const renew = document.querySelector("#renew");
    const message = document.querySelector("#download-state");
    const retire = text => {
      delivery.hidden = true;
      delivery.elements.ticket.value = "";
      renew.hidden = false;
      message.textContent = text;
    };
    const expired = "This link has expired. Get a new link to download the original.";
    const deadline = Date.now() + 29000;
    renew.hidden = true;
    const expiry = setTimeout(() => retire(expired), 29000);
    delivery.addEventListener("submit", event => {
      if (delivery.hidden || Date.now() >= deadline) {
        event.preventDefault();
        retire(expired);
        return;
      }
      // Defer clearing the ticket until the browser has encoded the POST.
      clearTimeout(expiry);
      delivery.hidden = true;
      setTimeout(() => retire("Download requested. Get a new link if you need to try again."), 0);
    });
    document.querySelector("#refresh-source").addEventListener("click", () => {
      clearTimeout(expiry);
      retire("After opening the full search, get a new link.");
    });
    window.addEventListener("pagehide", () => retire(expired));
  }
  const terms = document.querySelector("#words")?.defaultValue.trim();
  if (terms) {
    const words = document.querySelector("#phrase").defaultChecked ? [terms] : terms.split(/\s+/);
    const literals = words.sort((a, b) => b.length - a.length)
      .map(value => value.replace(/[.*+?^\${}()|[\]\\]/g, "\\$&"));
    const pattern = new RegExp(literals.join("|"), "giu");
    for (const box of document.querySelectorAll(".match")) {
      const text = box.textContent;
      const parts = document.createDocumentFragment();
      let start = 0;
      // A single-letter search should never produce thousands of DOM nodes.
      let remaining = 128;
      for (const match of text.matchAll(pattern)) {
        if (!remaining--) break;
        const mark = document.createElement("mark");
        mark.textContent = match[0];
        parts.append(text.slice(start, match.index), mark);
        start = match.index + match[0].length;
      }
      if (start) {
        parts.append(text.slice(start));
        box.replaceChildren(parts);
      }
    }
  }

  const focus = document.querySelector("#notice") || document.querySelector("#review-title")
    || document.querySelector("#reader .title") || document.querySelector("#count");
  if (focus) focus.focus({preventScroll: true});
  if (focus && focus.getBoundingClientRect().bottom > innerHeight) focus.scrollIntoView({block: "center"});

  // Do not restore an old result or receipt from the back/forward cache.
  window.addEventListener("pagehide", event => {
    if (event.persisted) document.body.replaceChildren();
  });
  window.addEventListener("pageshow", event => {
    if (event.persisted) location.replace(location.pathname);
  });
})();
