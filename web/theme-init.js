// Stamp the saved theme onto <html> before first paint, so the page never
// flashes the wrong one. A blocking classic script in <head> rather than an
// inline one, so `script-src 'self'` covers it without a hash or 'unsafe-inline'.
try {
  var saved = localStorage.getItem("twoclaws-theme");
  if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;
} catch (e) {
  /* private mode: fall through to the OS setting */
}
