"use strict";

(() => {
  const configuredUrl = "";
  const localHost = ["localhost", "127.0.0.1"].includes(window.location.hostname);
  const apiBase = configuredUrl || (localHost ? "http://127.0.0.1:8000" : "");

  window.VULN_APP_CONFIG = Object.freeze({
    apiBase: apiBase.replace(/\/+$/, ""),
  });
})();
