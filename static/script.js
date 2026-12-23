const $ = id => document.getElementById(id);

async function getJSON(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(res.status);
  return res.json();
}

$("form").addEventListener("submit", async e => {
  e.preventDefault();
  const out = $("result");
  out.className = "";
  out.textContent = "Checking…";
  try {
    const d = await getJSON("/api/lookup?q=" + encodeURIComponent($("q").value));
    out.className = d.verdict;
    out.textContent = d.verdict === "not listed"
      ? "Not listed in our feeds. This does not guarantee it is safe."
      : `${d.verdict.toUpperCase()}: ${d.category}, reported by ${d.source}` +
        (d.verdict === "suspicious" ? " (another address on this host is listed)" : "");
  } catch {
    out.textContent = "Lookup failed. Check the input and try again.";
  }
});

function fill(id, items) {
  $(id).replaceChildren(...items.map(text =>
    Object.assign(document.createElement("li"), { textContent: text })));
}

getJSON("/api/stats").then(d => {
  fill("cats", d.categories.map(c => `${c.category}: ${c.n}`));
  fill("recent", d.recent.map(r => `${r.url} (${r.category}, ${r.source})`));
});
