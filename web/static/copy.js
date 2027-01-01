// Copy buttons: <button data-copy="id"> copies the text of the element with
// that id. A file of its own, so the page's CSP allows no inline script.
document.addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-copy]");
  if (!button) return;
  const source = document.getElementById(button.dataset.copy);
  if (!source) return;
  const text = source.value !== undefined ? source.value : source.textContent;
  try {
    await navigator.clipboard.writeText(text.trim());
    const label = button.textContent;
    button.textContent = "Copied";
    setTimeout(() => { button.textContent = label; }, 1500);
  } catch {
    if (source.select) source.select();
  }
});

// Permission presets: <button data-preset="none|all"> unticks or ticks the
// enabled permission boxes of its form. Shown only when this script runs.
for (const p of document.querySelectorAll(".presets")) p.hidden = false;
document.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-preset]");
  if (!button) return;
  for (const box of button.form.querySelectorAll('input[name="perm"]:not(:disabled)')) {
    box.checked = button.dataset.preset === "all";
  }
});
