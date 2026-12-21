/*
 * SnipStash — reconstructed obfuscated webpack-style bundle (behaviour-equivalent).
 * The original was 654 KB, obfuscated with an rc4 string array (webcrack 2.16.0
 * undoes it). This implements the exact three gadgets the writeup relies on:
 *   1) path setter over input[name] -> __proto__ pollution
 *   2) widget branch -> __webpack_require__.e(303) dynamic chunk load
 *   3) automatic publicPath from document.currentScript (clobberable by img[name])
 */
(function () {
  "use strict";

  // ---- gadget 1: form-to-object path setter (no key allowlist) -------------
  function setPath(obj, name, value) {
    var parts = name.replace(/\]/g, "").split("[");
    var cur = obj;
    for (var i = 0; i < parts.length - 1; i++) {
      var k = parts[i];
      if (cur[k] == null || typeof cur[k] !== "object") cur[k] = {};
      cur = cur[k];
    }
    cur[parts[parts.length - 1]] = value;
  }
  function formToObject() {
    var o = {};
    var inputs = document.querySelectorAll("input[name]");
    for (var i = 0; i < inputs.length; i++) {
      setPath(o, inputs[i].name, inputs[i].value);
    }
    return o;
  }

  // ---- gadget 3: webpack automatic publicPath -----------------------------
  // named properties on document shadow builtins; <img name="currentScript">
  // placed before this script wins over the native getter.
  var publicPath;
  var doc = window.document;
  if (doc.currentScript) {
    publicPath = doc.currentScript.src;
  }
  publicPath = (publicPath || "").replace(/#.*$/, "").replace(/\?.*$/, "").replace(/\/[^\/]+$/, "/");

  // minimal chunk loader: creates a <script src=publicPath+"widget.chunk.js">
  function loadChunk(id, cb) {
    var s = document.createElement("script");
    s.src = publicPath + "widget.chunk.js";
    s.onload = function () { if (cb) cb(); };
    (document.head || document.body).appendChild(s);
  }

  // ---- gadget 2: widget branch driven by polluted Object.prototype --------
  function init() {
    formToObject();                       // pollution happens here
    var o = {};
    var w = o.widgets;                    // comes from Object.prototype
    if (w && w.enabled) {
      var target = document.getElementById("widgets");
      var xhr = new XMLHttpRequest();
      xhr.open("GET", "/widgets.json", true);
      xhr.onload = function () {
        loadChunk(303, function () {
          if (window.widget && window.widget.render) {
            window.widget.render(target, xhr.responseText);
          }
        });
      };
      xhr.send();
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
