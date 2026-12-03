(function () {
  "use strict";

  // 1. Live source inspection on /_mirror/new
  var srcInput = document.getElementById("rw-source-input");
  var inspectOut = document.getElementById("rw-inspect-result");
  var repoFields = document.getElementById("rw-repo-fields");
  var orgFields = document.getElementById("rw-org-fields");
  var repoNameInput = document.getElementById("rw-repo-name");
  var inspectTimer = null;

  function renderInspect(data) {
    if (!inspectOut) return;
    inspectOut.textContent = "";
    if (data.error) {
      inspectOut.className = "rw-banner err";
      inspectOut.textContent = data.error;
      return;
    }
    inspectOut.className = "rw-banner ok";
    var parts = [];
    if (data.kind === "github-org") {
      parts.push("GitHub " + (data.owner_type || "Org") + ": " + data.owner);
      if (typeof data.repo_count === "number") {
        parts.push(data.repo_count + " repos (" + (data.private_count || 0) + " private, " + (data.fork_count || 0) + " forks)");
      }
      if (repoFields) repoFields.style.display = "none";
      if (orgFields) orgFields.style.display = "block";
    } else {
      parts.push((data.kind === "github-repo" ? "GitHub Repo: " : "Git: ") + (data.canonical || data.clone_url));
      if (typeof data.size_kb === "number") {
        parts.push("~" + Math.round(data.size_kb / 1024) + " MB");
      }
      if (data.default_branch) {
        parts.push("default: " + data.default_branch);
      }
      if (data.ref_counts) {
        parts.push("branches=" + data.ref_counts.branches + " tags=" + data.ref_counts.tags + " PR_refs=" + data.ref_counts.pull);
      }
      if (repoNameInput && !repoNameInput.value && data.repo) {
        repoNameInput.value = data.repo;
      }
      if (repoFields) repoFields.style.display = "block";
      if (orgFields) orgFields.style.display = "none";
    }
    if (data.warning) {
      parts.push("Warning: " + data.warning);
      inspectOut.className = "rw-banner warn";
    }
    inspectOut.textContent = parts.join("  |  ");
  }

  function runInspect() {
    if (!srcInput || !inspectOut) return;
    var val = srcInput.value.trim();
    if (!val) {
      inspectOut.style.display = "none";
      return;
    }
    inspectOut.style.display = "block";
    inspectOut.className = "rw-banner";
    inspectOut.textContent = "Inspecting source...";
    var base = document.body.getAttribute("data-base") || "/_mirror";
    fetch(base + "/new/inspect?source=" + encodeURIComponent(val), { credentials: "same-origin" })
      .then(function (resp) {
        if (resp.redirected || resp.status === 401) {
          window.location.reload();
          return null;
        }
        return resp.json();
      })
      .then(function (data) {
        if (data) renderInspect(data);
      })
      .catch(function (err) {
        inspectOut.className = "rw-banner err";
        inspectOut.textContent = "Inspect failed: " + err;
      });
  }

  if (srcInput) {
    srcInput.addEventListener("input", function () {
      clearTimeout(inspectTimer);
      inspectTimer = setTimeout(runInspect, 450);
    });
    if (srcInput.value.trim()) {
      runInspect();
    }
  }

  // 2. Customize checkbox toggle
  var customCheck = document.getElementById("rw-customize-check");
  var customBox = document.getElementById("rw-custom-box");
  if (customCheck && customBox) {
    var syncCustom = function () {
      customBox.style.display = customCheck.checked ? "block" : "none";
    };
    customCheck.addEventListener("change", syncCustom);
    syncCustom();
  }

  // 3. Live SSE log stream on /_mirror/jobs
  var logPre = document.getElementById("rw-job-log");
  if (logPre && logPre.getAttribute("data-stream")) {
    var streamUrl = logPre.getAttribute("data-stream");
    var es = new EventSource(streamUrl, { withCredentials: true });
    var lines = [];
    es.onmessage = function (ev) {
      lines.push(ev.data);
      logPre.textContent = lines.join("\n");
      logPre.scrollTop = logPre.scrollHeight;
    };
    es.addEventListener("done", function () {
      es.close();
      setTimeout(function () { window.location.reload(); }, 900);
    });
    es.onerror = function () {
      es.close();
    };
  }
})();
