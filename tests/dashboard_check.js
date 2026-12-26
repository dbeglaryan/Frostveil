/* Run inside a real browser by test_dashboard_page.py, after app.js. It opens every view of a made-up
   case as a person would and leaves what went wrong on <html data-result>. */
(async () => {
  const wrong = [];
  const check = (ok, what) => { if (!ok) wrong.push(what); };
  const wait = ms => new Promise(done => setTimeout(done, ms));
  const page = document.getElementById("page");
  const open = async hash => { location.hash = hash; await wait(20); };
  const key = (el, name) => el.dispatchEvent(new KeyboardEvent("keydown", { key: name, bubbles: true, cancelable: true }));
  // In a narrow window the tabs scroll sideways and the search field is behind a button
  const narrow = async () => {
    await open("pii");
    const tab = page.querySelector(".fr-tab[aria-pressed=true]").getBoundingClientRect();
    check(tab.left >= 0 && tab.right <= innerWidth, "the open tab is in sight");
    const input = document.getElementById("search"), button = document.getElementById("search-open");
    button.click();
    check(document.activeElement === input, "the search field gets the focus");
    key(input, "Escape");
    check(document.activeElement === button, "Escape gives the focus back to the search button");
  };
  window.addEventListener("error", event => wrong.push("error: " + event.message));
  try {
    for (let i = 0; i < 200 && state.loading; i++) await wait(20);
    check(!state.error, "not loaded: " + state.error);
    if (innerWidth < 700) { await narrow(); document.documentElement.dataset.result = JSON.stringify(wrong); return; }
    const nasty = state.rows.find(r => r.artifact === "credential");

    // Every kind of record is on its page, as text, and its details show the exact values
    for (const name of Object.keys(VIEWS)) {
      await open(name);
      check(page.querySelector("h1").textContent === VIEWS[name].title, "title of " + name);
      check(!/undefined|\[object|NaN/.test(page.innerText), "broken text in " + name);
      const row = page.querySelector("tbody tr");
      if (name === "overview") continue;
      if (!row) { wrong.push("no rows in " + name); continue; }
      row.click();
      const details = document.querySelector(".case-details");
      check(details && details.textContent.includes(nasty.title), "details in " + name);
      if (name === "ioc") check(details.textContent.includes("made-up reason") && details.textContent.includes("14 October 2026"), "why and when of a finding");
      check(row.getAttribute("aria-selected") === "true", "picked row in " + name);
      check(!row.firstElementChild.classList.contains("fr-hide-narrow"), "first column goes away in a narrow window in " + name);
    }
    for (const type of new Set(state.rows.map(r => r.artifact))) {
      const home = Object.keys(VIEWS).find(name => rowsOf(name).some(r => r.artifact === type));
      check(home, "no page for " + type);
    }
    check(!document.querySelector("img, iframe, [onerror], [onclick]"), "stored text became part of the page");
    check(window.hit === undefined, "stored text ran as code");

    // A password is not on the page until Show is pressed, and is then exact
    await open("credentials");
    page.querySelector("tbody tr").click();
    const password = JSON.parse(nasty.extra).password;
    check(!document.body.textContent.includes(password), "password shown too early");
    const show = document.querySelector(".fr-secret + button");
    show.click();
    check(document.querySelector(".fr-secret").textContent === password, "password not exact");
    show.click();
    check(!document.body.textContent.includes(password), "password still there after Hide");

    // Pages, keys and focus
    await open("history");
    page.querySelector("[data-go=next]").click();
    await wait(20);
    check(location.hash === "#history/2" && document.activeElement.dataset.go === "next", "next page and focus");
    check(document.getElementById("scroll").scrollTop === 0, "starts at the top");
    let row = page.querySelector("tbody tr");
    row.focus();
    key(row, "ArrowDown");
    row = document.activeElement;
    key(row, "Enter");
    check(document.activeElement.id === "details-title", "Enter opens the details");
    key(document.activeElement, "Escape");
    check(!document.querySelector(".case-details") && document.activeElement === row, "Escape gives the focus back");

    // Search from any page, and back again
    await open("cookies");
    const input = document.getElementById("search");
    const search = async text => { input.value = text; key(input, "Enter"); await wait(10); };
    await search("Z\u00dcRICH");
    check(/^1 record found/m.test(page.innerText), "search finds accents in stored values");
    await search("news.example");
    check(page.innerText.includes("1 to 100 of 250"), "every match is counted");
    await search("nothing like this");
    check(page.innerText.includes("Nothing in this case matches"), "says when nothing matches");
    await search("");
    check(page.querySelector("h1").textContent === "Cookies", "clearing goes back");
  } catch (error) {
    wrong.push("stopped: " + error.stack);
  }
  document.documentElement.dataset.result = JSON.stringify(wrong);
})();
