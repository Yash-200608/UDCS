/* UDCS ui.js: the only first-party script. No eval, no inline handlers, no HTML strings.
   W0 covers copy-to-clipboard and dialog focus return; later milestones add folder
   upload and log autoscroll here, keeping the file under 200 lines. */
(function () {
  "use strict";

  var openers = new WeakMap(); // <dialog> -> the element that opened it

  function toast(message) {
    var region = document.getElementById("toasts");
    if (!region) { return; }
    var item = document.createElement("p");
    item.className = "toast";
    item.textContent = message;
    region.appendChild(item);
    window.setTimeout(function () { item.remove(); }, 4000);
  }

  /* [data-copy="text"] copies the text; [data-copy-target="id"] copies that element's text. */
  function copyText(button) {
    var targetId = button.getAttribute("data-copy-target");
    var source = targetId ? document.getElementById(targetId) : null;
    var text = source ? source.textContent : button.getAttribute("data-copy");
    if (!text || !navigator.clipboard) {
      toast("Copy is not available here. Select the text and copy it.");
      return;
    }
    navigator.clipboard.writeText(text.trim()).then(
      function () { toast("Copied to the clipboard."); },
      function () { toast("Could not copy. Select the text and copy it."); }
    );
  }

  /* [data-dialog-open="id"] opens that <dialog> modally and remembers the opener so that
     focus returns to it on close; [data-dialog-close] inside a dialog closes it. */
  function openDialog(button) {
    var dialog = document.getElementById(button.getAttribute("data-dialog-open"));
    if (!dialog || typeof dialog.showModal !== "function") { return false; }
    openers.set(dialog, button);
    dialog.showModal();
    return true;
  }

  function onDialogClose(event) {
    var dialog = event.target;
    var opener = openers.get(dialog);
    if (opener && document.contains(opener)) { opener.focus(); }
    openers.delete(dialog);
  }

  /* A poll that gets an error response (htmx does not swap 4xx/5xx) or never connects
     would stop for good, leaving the last "live" view on screen. Mark the region stale,
     show its note, and retry with a back-off (10, 20, 40, then every 60 s). A successful
     swap replaces the region, which clears all of this. */
  function pollFailed(event) {
    var elt = event.detail && event.detail.elt ? event.detail.elt : event.target;
    var region = elt instanceof Element ? elt.closest("[data-poll]") : null;
    if (!region) { return; }
    var xhr = event.detail ? event.detail.xhr : null;
    if (xhr && xhr.status === 429) {
      /* Rate limited, not broken: try again shortly without marking the view stale. */
      if (region.getAttribute("data-retry") === "pending") { return; }
      region.setAttribute("data-retry", "pending");
      window.setTimeout(function () {
        region.removeAttribute("data-retry");
        if (document.contains(region) && window.htmx) { window.htmx.trigger(region, "udcs:retry"); }
      }, 3000);
      return;
    }
    region.setAttribute("data-live", "stale");
    var note = region.querySelector(".poll-stale");
    if (note) { note.hidden = false; }
    if (region.getAttribute("data-retry") === "pending") { return; }
    var fails = parseInt(region.getAttribute("data-fails") || "0", 10);
    region.setAttribute("data-fails", String(fails + 1));
    region.setAttribute("data-retry", "pending");
    var wait = Math.min(10000 * Math.pow(2, fails), 60000);
    window.setTimeout(function () {
      region.removeAttribute("data-retry");
      if (document.contains(region) && window.htmx) { window.htmx.trigger(region, "udcs:retry"); }
    }, wait);
  }

  /* form[data-folder-upload]: when a folder is chosen, send each file under its
     webkitRelativePath (browsers send only the base name in a plain form post) with the
     CSRF token in a header. The server validates every name; nothing is trusted here.
     Without JavaScript the form posts natively. */
  function uploadFolder(form, event) {
    var input = form.querySelector("[data-folder-input]");
    var status = form.querySelector("[data-upload-status]");
    if (!input || !input.files || !input.files.length || !window.fetch || !window.FormData) { return; }
    event.preventDefault();
    var token = form.elements.csrf ? form.elements.csrf.value : "";
    var data = new FormData();
    for (var i = 0; i < input.files.length; i++) {
      var file = input.files[i];
      data.append("files", file, file.webkitRelativePath || file.name);
    }
    var show = function (text, state) {
      if (!status) { return; }
      status.hidden = false;
      status.textContent = text;
      status.setAttribute("data-state", state);
    };
    show("Uploading " + input.files.length + " files...", "busy");
    window.fetch(form.action, {
      method: "POST", body: data, credentials: "same-origin",
      headers: { "X-CSRF-Token": token }
    }).then(function (response) {
      if (response.redirected && response.ok) { window.location.assign(response.url); return null; }
      return response.text().then(function (text) {
        var page = new DOMParser().parseFromString(text, "text/html");
        var main = page.querySelector("main");
        var message = ((main || page.body).textContent || "").replace(/\s+/g, " ").trim();
        show(message.slice(0, 600) || "The upload was refused.", "error");
      });
    }, function () { show("The upload could not be sent. Check your connection and try again.", "error"); });
  }

  function init() {
    document.body.addEventListener("htmx:responseError", pollFailed);
    document.body.addEventListener("htmx:sendError", pollFailed);
    document.addEventListener("submit", function (event) {
      var form = event.target instanceof Element ? event.target.closest("form[data-folder-upload]") : null;
      if (form) { uploadFolder(form, event); }
    });
    document.addEventListener("click", function (event) {
      var target = event.target instanceof Element ? event.target : null;
      if (!target) { return; }
      var copy = target.closest("[data-copy], [data-copy-target]");
      if (copy) { copyText(copy); return; }
      var open = target.closest("[data-dialog-open]");
      if (open) { if (openDialog(open)) { event.preventDefault(); } return; }
      var close = target.closest("[data-dialog-close]");
      var parent = close ? close.closest("dialog") : null;
      if (parent) { parent.close(); }
    });
    // "close" does not bubble, so listen on each dialog directly.
    document.querySelectorAll("dialog").forEach(function (dialog) {
      dialog.addEventListener("close", onDialogClose);
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
