// Shared, same-origin enhancements. No local storage, third-party calls or query strings.
(() => {
  "use strict";
  const $ = (selector, root = document) => root.querySelector(selector);
  const all = (selector, root = document) => [...root.querySelectorAll(selector)];
  // Keep the direct handoff identical on both protected origins. Parse only
  // after the raw field names, order, values and empty controls are known.
  function publicBookmark(target) {
    const path = /^\/irs990\/query\/(filings_by_eins|ngo_related_orgs_sched_r|ngo_contractors_out|olms_vendors_paid)\/results\?([a-zA-Z0-9._=&-]{1,400})$/.exec(target);
    if (!path) return;
    const [, tool, query] = path;
    const tax = tool !== "olms_vendors_paid";
    const filing = tool === "filings_by_eins";
    const compact = tax
      ? /^ein_list=\d{2}-?\d{7}(?:&min_year=\d{4}&max_year=\d{4})?$/
      : /^scope=all&f_nums=(?:\d{1,6}|\d{3}-\d{3})(?:&min_year=\d{4}&max_year=\d{4})?$/;
    const form = tax
      ? /^state=(?:[A-Z]{2})?&min_year=(?:\d{4})?&max_year=(?:\d{4})?&ein_list=\d{2}-?\d{7}&_limit=500$/
      : /^mode=summary&scope=all&category=(?:50[12456])?&min_amount=(?:\d{1,13}(?:\.\d{1,2})?)?&f_nums=(?:\d{1,6}|\d{3}-\d{3})&union_name=&union_ein=&affiliation=&union_state=&payee_name=&recipient_ein=&recipient_state=&min_year=(?:\d{4})?&max_year=(?:\d{4})?&type_class=&purpose=&_limit=500$/;
    if (filing ? !/^ein_list=\d{2}-?\d{7}(?:&_limit=500)?$/.test(query)
               : !compact.test(query) && !form.test(query)) return;
    const fields = new URLSearchParams(query);
    const id = fields.get(tax ? "ein_list" : "f_nums");
    const first = fields.get("min_year"), last = fields.get("max_year");
    const state = fields.get("state");
    const states = "AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY";
    if (!/[1-9]/.test(id) || (state && !states.split(" ").includes(state)) ||
        [first, last].some(y => y && (y < "1900" || y > "2099")) || (first && last && first > last)) return;
    return { tool, tax, id, first, last, state, category: fields.get("category"), amount: fields.get("min_amount") };
  }

  // Only a public result can prefill the review box. Never fetch a supplied
  // address, submit a form, move a session, or use the fragment as HTML.
  const importer = $("[data-irs-bookmark]");
  if (importer && location.hash.startsWith("#irs-result=")) {
    const target = location.hash.slice("#irs-result=".length);
    history.replaceState(null, "", location.pathname);
    const shape = publicBookmark(target);
    if (shape && shape.tool === importer.dataset.irsBookmark) {
      const box = $('input[name="bookmark"]', importer);
      box.value = target;
      importer.open = true;
      box.focus();
    }
  }
  const small = matchMedia("(max-width:980px)");
  const directoryFilter = () => $("[data-tool-filters] [data-tool-filter]");
  // Use only the server-rendered links for the current grants. Keep the real
  // directory href for new tabs, older browsers and pages without the dialog.
  function setupFinder() {
    const dialog = $("[data-quick-directory]");
    const trigger = $(".rc-finder");
    if (!trigger || !dialog?.showModal) return;
    const input = $("[data-find-input]", dialog);
    const list = $(".rc-quick-results", dialog);
    const count = $("[data-find-count]", dialog);
    const normalize = text => text.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim();
    const groups = all("[data-find-source]", dialog).map(group => {
      const name = $("h3", group).textContent;
      const items = all("[data-quick-item]", group).map(link => ({
        link, text:normalize(name + " " + link.dataset.quickItem + " " + link.textContent)
      }));
      return { group, items };
    });
    let matches = [];
    const update = () => {
      const q = input.value.trim();
      const words = (normalize(q) || q).split(/\s+/);
      matches = [];
      for (const { group, items } of groups) {
        const start = matches.length;
        for (const { link, text } of items) {
          link.hidden = !words.every(word => text.includes(word));
          if (!link.hidden) matches.push(link);
        }
        group.hidden = start === matches.length;
      }
      count.textContent = matches.length ? matches.length + (matches.length === 1 ? " tool" : " tools")
        : "No matches. Try fewer words.";
      list.scrollTop = 0;
    };
    trigger.setAttribute("aria-haspopup", "dialog");
    trigger.addEventListener("click", event => {
      if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.altKey ||
          event.metaKey || event.shiftKey || dialog.open) return;
      event.preventDefault();
      input.value = "";
      update();
      dialog.showModal();
      input.focus();
    });
    input.addEventListener("input", update);
    dialog.addEventListener("close", () => {
      input.value = "";
      trigger.focus({ preventScroll:true });
    });
    dialog.addEventListener("keydown", event => {
      if (event.isComposing || event.ctrlKey || event.altKey || event.metaKey || event.shiftKey) return;
      const link = event.target.closest("[data-quick-item]");
      if (!link && event.target !== input) return;
      if (event.key === "Escape" && (link || input.value)) {
        event.preventDefault();
        if (link) input.select();
        else { input.value = ""; update(); }
        input.focus();
      } else if (matches.length && ["ArrowDown","ArrowUp"].includes(event.key)) {
        event.preventDefault();
        const i = matches.indexOf(link);
        const next = event.key === "ArrowDown" ? i + 1 : i < 0 ? matches.length - 1 : i - 1;
        (matches[next] || input).focus();
      } else if (event.key === "Enter" && !link && matches.length === 1) {
        event.preventDefault();
        matches[0].click();
      }
    });
  }
  function menu(visible) {
    const frame = $(".rc-frame");
    if (!frame) return;
    frame.classList.toggle("rc-visible", !!visible && small.matches);
    const expanded = small.matches ? !!visible : !frame.classList.contains("rc-compact");
    $("[data-toggle-menu]").setAttribute("aria-expanded", String(expanded));
    $(".rc-canvas").inert = !!visible && small.matches;
    const skip = $(".rc-skip");
    if (skip) skip.inert = !!visible && small.matches;
    if (visible && small.matches) $(".rc-rail a").focus();
  }
  small.addEventListener("change", () => menu(false));
  document.addEventListener("focusin", event => {
    const profile = $(".rc-user[open]");
    if (profile && !profile.contains(event.target)) profile.open = false;
  });
  document.addEventListener("change", e => {
    if (!e.target.matches("form[data-quick-search] select[name=source]")) return;
    const term = e.target.form.querySelector("input[name=term]");
    const scope = e.target.value;
    term.minLength = scope === "union" ? 1 : 2;
    term.placeholder = ({union:"Union file number, e.g. 123-456",payee:"Payee name, case-sensitive",
      irs:"Name or filer EIN",cfor:"Name or organization"})[scope] || "Name or organization";
    term.setAttribute("aria-label", term.placeholder);
    const hint = $("#rc-source-hint", e.target.form.parentNode);
    if (hint) {
      hint.dataset.initial ||= hint.textContent;
      hint.textContent = ({
        irs:"Enter the beginning of a contractor or officer name, or a nonprofit’s nine-digit EIN.",
        cfor:"Enter the beginning of a name. Use the results to distinguish contributions from payments.",
        union:"Enter the union file number to find annual reports and their reported payees.",
        payee:"Enter the beginning of a payee name exactly as filed, including capitalization."
      })[scope] || hint.dataset.initial;
    }
  });
  document.addEventListener("click", e => {
    const profile = $(".rc-user[open]");
    if (profile && !profile.contains(e.target)) profile.open = false;
    if (e.target.closest("[data-toggle-menu]")) {
      if (!small.matches) $(".rc-frame").classList.toggle("rc-compact");
      menu(small.matches);
    } else if (e.target.closest("[data-menu-dismiss]")) {
      menu(false);
      $("[data-toggle-menu]").focus();
    } else if (e.target.closest(".rc-rail a")) menu(false);
    // Only refocus the actual directory. Module and sample filters stay local.
    if (e.target.closest("a[data-section=tools]") && !e.defaultPrevented && e.button === 0 &&
        !e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey && directoryFilter()) {
      e.preventDefault();
      directoryFilter().focus();
    }
    if (e.target.closest("[data-close]")) e.target.closest("dialog").close();
    if (e.target.closest("[data-create]") && $("#rc-new-case") &&
        ($("#rc-new-case input[name=state]") || $(".rc-frame[data-preview='1']"))) {
      e.preventDefault();
      $("#rc-new-case").showModal();
    }
  });
  document.addEventListener("keydown", e => {
    if (e.target.closest("#rc-task-dialog")) return; // Leave Escape to the native dialog.
    const filter = $("[data-tool-filter]:not([data-sample-filter])");
    const currentTool = e.target.closest("a[data-tool]");
    if (filter && (e.target === filter || currentTool) && !e.isComposing &&
        !e.ctrlKey && !e.metaKey && !e.altKey && !e.shiftKey) {
      if (e.key === "Escape") {
        e.preventDefault();
        if (currentTool) filter.select();
        else clearTools(filter);
        return;
      }
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        const tools = all("a[data-tool]:not([hidden])");
        if (!tools.length) return;
        e.preventDefault();
        const index = tools.indexOf(currentTool);
        const next = e.key === "ArrowDown" ? index + 1 : index < 0 ? tools.length - 1 : index - 1;
        (tools[next] || filter).focus();
        return;
      }
    }
    if (e.key === "Escape" && $(".rc-visible")) {
      menu(false);
      $("[data-toggle-menu]").focus();
    }
    if (e.key === "Escape" && $(".rc-user[open]")) {
      $(".rc-user").open = false;
      $(".rc-user summary").focus();
    }
    if (e.key !== "/" || e.ctrlKey || e.altKey || e.metaKey || e.isComposing || e.defaultPrevented ||
        e.target.closest("input,select,textarea,[contenteditable],dialog") ||
        !$(".rc-frame") || $(".rc-frame").closest("[hidden]") || $(".rc-visible")) return;
    if (!$(".rc-finder")) return;
    e.preventDefault();
    $(".rc-finder").click();
  });
  function clearTools(filter) {
    const scope = $("[data-tool-scope]");
    if (scope) scope.value = "";
    filter.value = "";
    filter.dispatchEvent(new Event("input", { bubbles:true }));
    filter.focus();
  }
  function toolCount(shown, total) {
    return (shown === total ? total : shown + " of " + total) + (total === 1 ? " tool" : " tools");
  }
  function filterTools(filter) {
    const sample = filter.hasAttribute("data-sample-filter");
    const query = filter.value.toLowerCase().trim();
    // Break up punctuation in tool terms such as “non-profit” and “full-text”.
    // A punctuation-only input must not turn into a match for every tool.
    const words = sample ? query : query.replace(/[^\p{L}\p{N}]+/gu," ").trim();
    const terms = (words || query).split(/\s+/);
    const scope = $("[data-tool-scope]");
    const grouped = !!scope?.closest("[data-group-filters]");
    const category = grouped ? "group" : "module";
    const tools = all("[data-tool]");
    const matches = new Map();
    let count = 0;
    for (const node of tools) {
      const text = (node.dataset.tool + " " + node.textContent).toLowerCase();
      const found = terms.every(word => text.includes(word));
      const id = scope && (grouped ? node.closest("[data-tool-group]").dataset.toolGroup :
        node.closest("[data-tool-module]").dataset.toolModule);
      if (found && scope) {
        // Count keyword hits across assigned sections before narrowing to one.
        matches.set(id, (matches.get(id) || 0) + 1);
        matches.set("", (matches.get("") || 0) + 1);
      }
      node.hidden = !found || Boolean(scope?.value && scope.value !== id);
      if (!node.hidden) count++;
    }
    for (const node of all("[data-tool-group],[data-tool-module]")) {
      const shown = all("[data-tool]:not([hidden])", node).length;
      node.hidden = !shown;
      if (!scope) continue;
      const total = all("[data-tool]", node).length;
      $("[data-tool-count]", node).textContent = node.hasAttribute("data-tool-module") ?
        toolCount(shown,total) : shown === total ? total : shown + " of " + total;
    }
    const status = $("[data-filter-status]");
    if (scope) {
      for (const option of scope.options) {
        option.label = option.textContent + " (" + (matches.get(option.value) || 0) + ")";
      }
      $("[data-tool-clear]").disabled = !(terms[0] || scope.value);
      const elsewhere = !count && scope.value && matches.get("");
      const expand = $("[data-tool-expand]");
      if (expand) expand.hidden = !elsewhere;
      status.textContent = count ? toolCount(count,tools.length) : elsewhere ?
        "No matches in this " + category + ". " + elsewhere + (elsewhere === 1 ? " tool matches" : " tools match") + " elsewhere." :
        "No tools found. Try another keyword or " + category + ".";
      status.hidden = false;
      return;
    }
    status.hidden = !terms[0];
    const type = sample ? "record" : "tool";
    status.textContent = count ? count + " " + type + (count === 1 ? "" : "s") : "No " + type + "s found. Try a shorter search.";
  }
  document.addEventListener("input", event => {
    if (event.target.matches("[data-tool-filter]")) filterTools(event.target);
  });
  function setupTools() {
    const panel = $("[data-tool-filters],[data-group-filters]");
    const browse = $("[data-browse-tools]");
    if (browse) {
      const list = $("#rc-module-tools");
      browse.onclick = event => {
        // Tapping Browse should show the list without opening the on-screen keyboard.
        const target = event.pointerType === "touch" ? list : $("[data-tool-filter],a[data-tool]",list);
        target.focus({preventScroll:true});
        list.scrollIntoView({block:"start"});
      };
      browse.hidden = false;
    }
    if (!panel || !panel.hidden) return;
    const filter = $("[data-tool-filter]",panel);
    const scope = $("[data-tool-scope]",panel);
    scope.addEventListener("change", () => filterTools(filter));
    $("[data-tool-clear]",panel).addEventListener("click", () => clearTools(filter));
    $("[data-tool-expand]",panel)?.addEventListener("click", () => {
      scope.value = "";
      filterTools(filter);
      filter.focus();
    });
    filterTools(filter);
    panel.hidden = false;
  }
  function setupTasks() {
    const picker = $("[data-task-picker][hidden]");
    const dialog = $("#rc-task-dialog");
    if (!picker || !dialog?.showModal) return;
    const content = $("[data-task-content]", dialog);
    const sources = new Map(all("a[data-task-source]").map(link => [link.dataset.taskSource, link]));
    const restore = [];
    // Move only the server-authorized anchors. Keep their settings, tab
    // preference and original positions, even during an active tool filter.
    function place(link, container, action) {
      // Preserve card size behind the modal with an inert, unlinked label.
      const slot = document.createElement("span");
      slot.setAttribute("aria-hidden", "true");
      slot.className = link.className;
      slot.hidden = link.hidden;
      for (const child of link.childNodes) slot.append(child.cloneNode(true));
      link.replaceWith(slot);
      const hint = $("p", container);
      const described = link.getAttribute("aria-describedby");
      const label = link.getAttribute("aria-label");
      const children = [...link.childNodes];
      if (action) {
        link.className = "rc-inline";
        link.removeAttribute("aria-label");
        link.replaceChildren(action, $(".rc-icon",link));
      }
      hint.id = "rc-task-note-" + restore.length;
      link.setAttribute("aria-describedby", hint.id);
      link.hidden = false;
      container.insertBefore(link, container.matches("li") ? hint : null);
      return () => {
        if (action) {
          link.className = slot.className;
          if (label !== null) link.setAttribute("aria-label", label);
          link.replaceChildren(...children);
        }
        link.hidden = slot.hidden;
        if (described !== null) link.setAttribute("aria-describedby", described);
        else link.removeAttribute("aria-describedby");
        hint.removeAttribute("id");
        slot.replaceWith(link);
      };
    }
    dialog.addEventListener("close", () => {
      for (const reset of restore.splice(0)) reset();
      dialog.removeAttribute("aria-describedby");
      content.replaceChildren();
    });
    function show(button) {
      $("#rc-path-heading", dialog).textContent = $("span", button).textContent;
      $("p", content).id = "rc-path-intro";
      dialog.setAttribute("aria-describedby", "rc-path-intro");
      const back = $("[data-task-return]"), footer = $("footer", dialog);
      if (back && footer) restore.push(place(back, footer));
      dialog.showModal();
      dialog.scrollTop = 0;
    }
    // Move only the links and notes authorized by the rendered catalog.
    // Choosing an option never opens a form or reads a campaign workspace.
    const menu = $("[data-specialist-menu]")?.content;
    const checks = new Map(all("[data-next-checks]").map(panel => [panel.dataset.nextChecks, panel]));
    const choices = new Map();
    if (menu) {
      const routes = new Map(all("a[data-specialist-source]").map(a => [a.dataset.specialistSource, a]));
      for (const [key, link] of sources) routes.set("task-" + key, link);
      const actions = new Map([
        ["desk", "Open the investigation desk"],
        ["task-investigations", "Open investigations and workspace selection"],
        ["task-saved_findings", "Open saved findings"],
        ["task-model", "Open natural language and follow-ups"],
        ["lobbying_political_activity", "Open Schedule C disclosures"]
      ]);
      for (const option of all("option", menu)) {
        const key = option.dataset.source || option.value;
        const link = routes.get(key);
        if (!link) { option.remove(); continue; }
        const action = actions.get(key) || "Open " + option.text[0].toLowerCase() + option.text.slice(1);
        const report = option.hasAttribute("data-console-report") ? sources.get(option.value) : null;
        choices.set(option.value, {link, report, action, note:option.dataset.note});
      }
      for (const group of all("optgroup", menu)) if (!group.childElementCount) group.remove();
      const open = $("[data-specialist-open]");
      if (choices.size) {
        $("[data-specialist-fallback]").hidden = true;
        open.hidden = false;
        open.addEventListener("click", () => {
          if (dialog.open || restore.length) return;
          content.replaceChildren(menu.cloneNode(true));
          const select = $("select", content);
          specialist(select);
          show(open);
        });
      }
    }
    function specialist(select, value) {
      content.append($("[data-specialist-cta]").content.cloneNode(true));
      const box = $(".rc-specialist-action", content);
      if (select) $("strong", box).hidden = true;
      const undo = [];
      function update() {
        reset();
        const key = select ? select.value : value;
        const choice = choices.get(key);
        $("p", box).textContent = choice.note;
        // A guided step may already contain this report. Keep its position
        // and offer the original form alongside, without a duplicate link.
        if (choice.report && !content.contains(choice.report)) {
          undo.push(place(choice.report, box, "Open Console report"));
        }
        undo.push(place(choice.link, box, choice.report ? "Original report options" : choice.action));
        const panel = checks.get(key);
        if (panel) {
          const slot = document.createComment("Next checks");
          panel.replaceWith(slot);
          content.append(panel);
          undo.push(() => slot.replaceWith(panel));
        }
      }
      function reset() { while (undo.length) undo.pop()(); }
      update();
      restore.push(reset);
      select?.addEventListener("change", update);
    }
    for (const button of all("[data-task-choice]", picker)) {
      const plan = button.nextElementSibling.content;
      if (!all("[data-task-step]", plan).every(step => sources.has(step.dataset.taskStep))) {
        button.hidden = true;
        continue;
      }
      button.addEventListener("click", () => {
        if (dialog.open || restore.length) return;
        content.replaceChildren(plan.cloneNode(true));
        for (const step of all("[data-task-step]", content)) restore.push(place(sources.get(step.dataset.taskStep), step));
        const next = button.dataset.specialistChoice;
        if (choices.has(next)) specialist(null, next);
        show(button);
      });
    }
    if ($("[data-task-choice]:not([hidden])", picker)) picker.hidden = false;
  }
  function hidden(form, name, value) {
    const input = document.createElement("input");
    input.type = "hidden";
    input.name = name;
    input.value = value;
    form.append(input);
  }
  function sign(form, data) {
    hidden(form, "state", data.state);
    hidden(form, "csrf", data.csrf);
  }
  function savedScope(item) {
    const both = $('form[data-quick-search] option[value="both"]')?.textContent || "Both sources";
    const source = ({both,irs:"IRS filings",cfor:"Campaign finance",union:"Union file number",payee:"Union payee"}[item.source] || "Search");
    if (item.source !== "both" && item.source !== "cfor") return source;
    const roles = {"":"All roles",contributor:"Contributor",payee:"Payee",employer:"Employer mention",statement:"Committee role"};
    return source + " · " + roles[item.role || ""];
  }
  function row(item, cases) {
    const button = document.createElement("button");
    button.type = "submit";
    button.className = "rc-item";
    const symbol = document.createElement("span"), caption = document.createElement("span");
    const label = document.createElement("strong"), detail = document.createElement("small");
    const icon = $('.rc-navlink[data-section="' + (cases ? "cases" : "saved") + '"] svg');
    symbol.append(icon.cloneNode(true));
    label.textContent = cases ? item.title : item.label;
    detail.textContent = cases ?
      item.count + " saved" + (item.updated_at ? " · " + item.updated_at.slice(0,10) : "") :
      savedScope(item);
    caption.append(label, detail);
    button.append(symbol, caption, $(".rc-crumb>.rc-icon").cloneNode(true));
    return button;
  }
  function shelves(data, preview) {
    for (const key of ["cases", "saved"]) {
      const shelf = $('[data-shelf="' + key + '"]');
      const empty = $(".rc-placeholder", shelf);
      if (data[key].length === 0) {
        empty.textContent = empty.dataset.empty;
        continue;
      }
      const items = document.createDocumentFragment();
      for (const item of data[key].slice(0, 3)) {
        const button = row(item, key === "cases");
        if (preview) {
          button.type = "button";
          button.dataset[key] = item.id;
          items.append(button);
          continue;
        }
        const form = document.createElement("form");
        // A form control named "action" shadows the form's action property.
        form.action = $("form[data-quick-search]").getAttribute("action");
        form.method = "post";
        sign(form, data);
        hidden(form, "action", key === "cases" ? "open" : "run_search");
        hidden(form, key === "cases" ? "case_id" : "search_id", item.id);
        form.append(button);
        items.append(form);
      }
      shelf.replaceChildren(items);
    }
  }
  async function hydrate(form) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 6500);
    try {
      const moduleStart = form.hasAttribute("data-module-start");
      const response = await fetch("/research-console/finance/summary", {
        method: moduleStart ? "HEAD" : "GET",
        mode:"same-origin", cache:"no-store", redirect:"error", credentials:"same-origin",
        signal:controller.signal, headers:{"Accept":"application/json"}
      });
      if (response.status !== 200) throw Error();
      if (moduleStart) {
        const state = response.headers.get("X-RC-Form"), csrf = response.headers.get("X-RC-Proof");
        if (!state || !/^[.A-Za-z0-9_-]{1,1024}$/.test(state) || !/^[a-f0-9]{64}$/.test(csrf)) throw Error();
        sign(form, {state, csrf});
      } else {
        if (!response.headers.get("Content-Type")?.startsWith("application/json")) throw Error();
        const data = await response.json();
        if (!data.state || !data.csrf || !Array.isArray(data.cases) || !Array.isArray(data.saved)) throw Error();
        sign(form, data);
        sign($("[data-new-case]"), data);
        shelves(data, false);
      }
      $("button", form).disabled = false;
    } catch {
      form.hidden = true;
      const hint = $("#rc-source-hint");
      if (hint) hint.hidden = true;
      $("[data-panel-error]").hidden = false;
    } finally {
      clearTimeout(timeout);
    }
  }
  function setupLibrary() {
    const tools = $("[data-library-tools]");
    if (!tools || !tools.hidden) return;
    const query = $("[data-library-filter]", tools), decision = $("[data-library-decision]", tools);
    const clear = $("[data-library-clear]", tools), status = $("[data-library-status]", tools);
    const rows = all("[data-library-item]");
    function filter() {
      const words = query.value.toLowerCase().trim().split(/\s+/);
      const kind = decision?.value;
      let count = 0;
      for (const row of rows) {
        const text = $("[data-library-text]", row).textContent.toLowerCase();
        row.hidden = Boolean(kind && !row.dataset.libraryItem.split(" ").includes(kind))
          || !words.every(word => text.includes(word));
        if (!row.hidden) count++;
      }
      status.textContent = count ? count + " of " + rows.length + " shown" : "No matches";
      clear.hidden = !(words[0] || kind);
    }
    query.addEventListener("input", filter);
    decision?.addEventListener("change", filter);
    clear.addEventListener("click", () => {
      query.value = "";
      if (decision) decision.value = "";
      filter();
      query.focus();
    });
    filter();
    tools.hidden = false;
  }
  function setupEvidenceFinder() {
    const finder = $(".evidence .case-finder[hidden]");
    if (!finder) return;
    const query = $("#evidence-query", finder), list = $("#evidence-links", finder);
    const clear = $("button", finder), status = $("[role=status]", finder);
    const back = document.createElement("a");
    back.href = "#evidence-query";
    back.textContent = "Back to finder";
    back.className = "finder-return";
    const normalize = text => text.normalize("NFKC").trim().toLowerCase().replace(/\s+/g, " ");
    const entries = [];
    // Read only displayed metadata, including the saved decision, never the
    // draft selector, private notes, hidden record details or prior reviews.
    for (const article of all(':scope > article.hit, #case-references > article', finder.closest(".evidence"))) {
      const match = /^(citation|reference)-([1-9]\d*)$/.exec(article.id);
      if (!match) continue;
      const citation = match[1] === "citation";
      function field(selector) {
        const element = $(":scope > " + selector, article);
        if (element && !element.closest("[hidden], [aria-hidden=true], .sr")) return element.textContent.trim();
      }
      const title = field(citation ? ".identity > h3" : "h4");
      const source = field(citation ? ".byline > .badge" : ".kicker");
      if (!title || !source) continue;
      const number = (citation ? "Citation " : "Reference ") + match[2];
      const role = citation && field(".byline > span:not(.badge)");
      const party = citation && field(".party");
      const caption = [number, source, role].filter(Boolean).join(" · ");
      const context = citation && [field(".hint > [data-evidence-date]"), field(".saved > .decision")]
        .filter(Boolean).join(" · ");
      const item = document.createElement("li"), link = document.createElement("a");
      link.href = "#" + article.id;
      link.addEventListener("click", () => article.prepend(back));
      for (const [tag, text] of [["small", caption], ["bdi", title], ["bdi", party], ["small", context]]) {
        if (!text) continue;
        const line = document.createElement(tag);
        line.textContent = text;
        link.append(line);
      }
      item.append(link);
      entries.push({item, number:normalize(number), text:normalize([caption, title, party, context].filter(Boolean).join(" "))});
    }
    if (!entries.length) return;
    function filter() {
      const value = normalize(query.value), words = value.split(" ");
      const exact = /^(citation|reference) \d+$/.test(value);
      const found = entries.filter(row => exact ? row.number === value : words.every(word => row.text.includes(word)));
      list.replaceChildren(...found.map(row => row.item));
      list.scrollTop = 0;
      status.textContent = found.length ? found.length + " of " + entries.length + " shown" :
        "No matches. Try a shorter name or clear the filter.";
      clear.hidden = !query.value;
    }
    query.addEventListener("input", filter);
    query.addEventListener("keydown", event => {
      if (event.key !== "Enter" || event.isComposing) return;
      event.preventDefault();
      if (list.childElementCount === 1) $("a", list).click();
      else $("a", list)?.focus();
    });
    clear.addEventListener("click", () => {
      query.value = "";
      filter();
      query.focus();
    });
    function reset() {
      query.value = "";
      list.replaceChildren();
      back.remove();
    }
    finder.addEventListener("toggle", () => finder.open ? filter() : reset());
    window.addEventListener("pagehide", reset);
    finder.hidden = false;
  }
  function setupReview() {
    const editors = all(".read-one .one-review form, .evidence details.review form");
    if (!editors.length) return;
    // The form already holds the original values. Never keep a second draft.
    function changed(editor) {
      const {note,decision} = editor.elements;
      if (note.value !== note.defaultValue) return note;
      if (!decision.selectedOptions[0]?.defaultSelected) return decision;
    }
    for (const editor of editors) {
      const inline = editor.closest("details.review");
      const status = $("[data-review-status]",inline || editor.closest(".one-review"));
      if (!status) continue;
      const hint = status.textContent;
      function update() {
        const dirty = Boolean(changed(editor));
        if (dirty === status.classList.contains("warning")) return;
        status.classList.toggle("warning",dirty);
        status.textContent = !dirty ? hint : inline ? " · Unsaved changes" : "Unsaved changes. Save this review before leaving.";
      }
      editor.addEventListener("input", update);
      editor.addEventListener("change", update);
      update();
    }
    function leave(event, saving) {
      if (event.defaultPrevented) return;
      const pending = editors.filter(editor => editor !== saving).map(changed).filter(Boolean);
      if (!pending.length) return;
      const other = pending.length === 1 ? "another review" : pending.length + " other reviews";
      const question = saving ? "Save this review and discard unsaved changes to " + other + "?" :
        pending.length === 1 ? "Discard unsaved changes to this review?" : "Discard unsaved changes to " + pending.length + " reviews?";
      if (window.confirm(question)) return;
      event.preventDefault();
      const details = pending[0].closest("details.review");
      if (details) details.open = true;
      pending[0].focus();
    }
    // Only same-tab app navigation. Sign-out, browser controls and downloads
    // remain independent of this local editing reminder.
    document.addEventListener("submit", event => {
      const form = event.target;
      const target = event.submitter?.getAttribute("formtarget") || form.target;
      if (!form.closest(".rc-finance") || form.closest(".case-download") || (target && target !== "_self")) return;
      leave(event, editors.includes(form) ? form : null);
    });
    document.addEventListener("click", event => {
      if (event.button !== 0 || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
      const link = event.target.closest("a[href]");
      if (!link || link.getAttribute("href").startsWith("#") || link.hasAttribute("download") ||
          link.pathname.endsWith("/usermgr/signout") || (link.target && link.target !== "_self")) return;
      leave(event);
    });
  }
  function setupChecksums() {
    const digest = value => /^[a-f0-9]{64}$/i.test(value) ? value.toLowerCase() : "";
    for (const panel of all("[data-collections] [data-checksum]")) {
      const button = $("[data-compare]", panel);
      const result = $("[data-outcome]", panel);
      const recorded = $("[data-recorded]", panel);
      let generation = 0;
      function invalidate() {
        generation++;
        result.textContent = "";
      }
      panel.addEventListener("input", invalidate);
      panel.addEventListener("change", invalidate);
      button.addEventListener("click", async () => {
        const expected = digest($("[data-expected]", panel).value);
        const current = ++generation;
        if (!expected) {
          result.textContent = "Enter all 64 hexadecimal characters of the expected SHA-256.";
          return;
        }
        let actual;
        if (recorded) {
          actual = digest(recorded.textContent);
        } else {
          const file = $("[data-archive]", panel).files[0];
          const pasted = $("[data-local]", panel).value;
          if (!!file === !!pasted) {
            result.textContent = "Choose one file or paste one calculated checksum.";
            return;
          }
          if (file) {
            if (!/\.wacz$/i.test(file.name) || !file.size || file.size > 64 * 1024 * 1024 || !window.crypto?.subtle) {
              result.textContent = "Choose a nonempty WACZ up to 64 MiB or paste the locally calculated SHA-256.";
              return;
            }
            button.disabled = true;
            result.textContent = "Checking this file in your browser…";
            try {
              const bytes = await file.arrayBuffer();
              if (current !== generation) return;
              const buffer = await window.crypto.subtle.digest("SHA-256", bytes);
              actual = Array.from(new Uint8Array(buffer), v => v.toString(16).padStart(2, "0")).join("");
            } catch {
              if (current === generation) result.textContent = "Cannot read this file. Paste the locally calculated SHA-256.";
              return;
            } finally {
              button.disabled = false;
            }
          } else actual = digest(pasted);
        }
        if (current !== generation) return;
        if (!actual) {
          result.textContent = "The comparison needs two full SHA-256 values.";
          return;
        }
        result.textContent = (expected === actual ? "Checksums match. " : "Checksums differ. ") +
          (recorded ? "Compared with the displayed capture." : "File SHA-256 · " + actual);
      });
    }
  }
  // Only focus a unique, existing destination supplied by the authorized page.
  // No navigation, URL construction, clipboard access or form submission.
  function formShortcut(section, after, selectedKey, status) {
    const selector = "a[data-plan-form]";
    const original = new Map(all(selector, section).map(a => [a, [a.dataset.planForm, a.href]]));
    const button = document.createElement("button");
    button.type = "button";
    button.className = "rc-btn rc-ghost";
    button.textContent = "Show matching form link";
    button.hidden = true;
    after.after(button);
    function update() {
      const key = selectedKey();
      const matches = key ? all(selector, section).filter(a => a.dataset.planForm === key) : [];
      const link = matches[0], known = original.get(link);
      button.hidden = !(matches.length === 1 && known && known[0] === key && known[1] === link.href &&
        link.protocol === "https:" && !link.search && link.target === "_blank" &&
        link.relList.contains("noopener") && link.relList.contains("noreferrer") &&
        !link.closest("[hidden], [inert], [aria-hidden=true]"));
      if (button.hidden) return;
      const name = link.textContent.replace(/\s*↗$/, "").trim();
      button.setAttribute("aria-description", "Move to the " + name + " link. Your plan stays here.");
      return link;
    }
    button.addEventListener("click", () => {
      const link = update();
      if (!link) {
        status.textContent = "The matching link is unavailable. Check the collection options.";
        return;
      }
      const disclosure = link.closest("details");
      if (disclosure) disclosure.open = true;
      link.focus({preventScroll:true});
      link.scrollIntoView({block:"center", inline:"nearest"});
      status.textContent = "Form link focused. Open it separately to review the form. No plan details were sent.";
    });
    return update;
  }
  function setupCaptureShortcut() {
    const section = $("[data-collections]");
    if (!section) return;
    const plan = $("[data-capture-plan]", section);
    if (!plan) return;
    const result = $("[data-plan-result]", plan), method = $("[data-plan-method]", plan);
    const update = formShortcut(section, $("[data-plan-build]", plan),
      () => !result.hidden && method.value, $("[data-plan-status]", plan));
    // The planner validates, invalidates or clears the result at the control.
    // Observe the resulting visibility as each event bubbles up to the panel.
    for (const event of ["click", "change", "input"]) plan.addEventListener(event, update);
  }
  function setupDistrictPlan() {
    // The host emits this marker only for authorized district directory results.
    // Read the displayed columns once. Never copy a form, a ticket or a hidden row.
    const panel = $("[data-district-plan][hidden]");
    const table = panel?.nextElementSibling;
    if (!table?.matches(".mh-table")) return;
    const rows = all("tbody tr", table).map(row => {
      const fields = all("td[dir=auto]", row).map(cell => cell.textContent);
      const [id, nces, name, state, type, enrollment, website, updated] = fields;
      return {row, fields, id, nces, name, state, type, enrollment, website, updated};
    });
    if (!rows.length || rows.length > 25 || new Set(rows.map(r => r.id)).size !== rows.length ||
        rows.some(r => r.fields.length !== 8 || !/^[1-9]\d{0,18}$/.test(r.id) ||
          !/^[A-Z]{2}$/.test(r.state) || r.state !== rows[0].state)) return;
    const node = (tag, text, style) => {
      const item = document.createElement(tag);
      if (text) item.textContent = text;
      if (style) item.className = style;
      return item;
    };
    const button = (label, click) => {
      const item = node("button", label, "rc-btn rc-ghost");
      item.type = "button";
      item.addEventListener("click", click);
      return item;
    };
    const jobs = [
      ["Board source discovery", "Check existing sources and platform filters. Brave Search can use paid quota.", "discover"],
      ["Board meeting sync", "Check active sources, platform, last sync and meeting dates before choosing monitoring or backfill.", "sync"],
      ["Labor agreement discovery", "Check website eligibility, past scans, archive options and AI settings.", "discovery"]
    ];
    const purpose = node("select");
    jobs.forEach(([title], index) => purpose.add(new Option(title, String(index))));
    const ids = node("input"), plan = node("textarea");
    plan.rows = 7;
    for (const field of [ids, plan]) {
      field.readOnly = true;
      field.autocomplete = "off";
      field.spellcheck = false;
    }
    const line = node("div", "", "mh-line");
    for (const [title, control] of [["Collection task", purpose], ["Local district IDs", ids], ["Plan summary", plan]]) {
      const label = node("label", title, control === plan ? "mh-reason" : "");
      label.append(control);
      line.append(label);
    }
    const notice = node("p", "", "rc-quiet");
    notice.setAttribute("role", "status");
    let revision = 0;
    async function copy(field, success) {
      const version = ++revision;
      try {
        await navigator.clipboard.writeText(field.value);
        if (revision === version) notice.textContent = success;
      } catch {
        if (revision !== version) return;
        field.focus();
        field.select();
        notice.textContent = "Copy the selected text with Ctrl+C or Command+C.";
      }
    }
    const copyIds = button("Copy district IDs", () => copy(ids, "Local district IDs copied."));
    const copyPlan = button("Copy plan", () => copy(plan, "Plan copied."));
    const clear = button("Clear selection", () => {
      rows.forEach(r => { r.box.checked = false; });
      update();
      rows[0].box.focus();
    });
    const warning = "No district selection is sent. Collection forms use filters and can include other districts or skip selected ones. " +
      "Local IDs are for reference only. A maximum district count does not target this list.";
    const actions = node("div", "", "mh-line");
    actions.append(copyIds, copyPlan, clear);
    const section = $("[data-education-links]");
    const showLink = section && formShortcut(section, copyPlan,
      () => plan.value && jobs[purpose.selectedIndex][2], notice);
    panel.append(node("h3", "Plan a collection"),
      node("p", "Select districts in the table. This plan stays on this page and runs no searches or jobs."),
      node("p", warning, "mh-warning"), line, actions, notice);
    const heading = node("th", "Plan");
    heading.scope = "col";
    $("thead tr", table).prepend(heading);
    for (const r of rows) {
      const cell = node("td"), box = node("input");
      box.type = "checkbox";
      box.autocomplete = "off";
      box.setAttribute("aria-label", "Include " + r.name + " (district " + r.id + ")");
      box.addEventListener("change", update);
      r.box = box;
      cell.append(box);
      r.row.prepend(cell);
    }
    function update() {
      revision++;
      const selected = rows.filter(r => r.box.checked);
      const count = selected.length + " of " + rows.length + " displayed districts selected" +
        (panel.dataset.partial === "1" ? " · More matches exist" : "");
      notice.textContent = count;
      copyIds.disabled = copyPlan.disabled = clear.disabled = !selected.length;
      // Preserve identifiers as strings, including NCES leading zeros and 64-bit local IDs.
      ids.value = selected.map(r => r.id).join(", ");
      plan.value = "";
      if (!selected.length) return showLink?.();
      const [task, hint] = jobs[purpose.selectedIndex];
      const types = [...new Set(selected.map(r => r.type))];
      const sizes = selected.map(r => r.enrollment).filter(n => /^\d{1,19}$/.test(n)).map(BigInt);
      const allSizes = sizes.length === selected.length;
      const low = sizes.reduce((a,b) => a < b ? a : b, sizes[0]);
      const high = sizes.reduce((a,b) => a > b ? a : b, sizes[0]);
      const notes = [
        task + " · " + (panel.dataset.release || "Displayed directory"),
        count,
        "State · " + selected[0].state,
        "Agency types · " + types.map(type => type || "Unknown").join(" / "),
        "Enrollment excluding AE · " + (allSizes ? low + " to " + high : "Unknown for some selections. Check before filtering."),
        warning, hint,
      ];
      for (const r of selected) {
        const site = r.website === "1" ? "yes" : r.website === "0" ? "no" : "unknown";
        notes.push("District " + r.id + " · NCES " + (/^\d{7}$/.test(r.nces) ? r.nces : "unknown") +
          " · " + r.name + " · " + (r.type || "Unknown type") + " · enrollment " + (r.enrollment || "unknown") +
          " · searchable website " + site + " · updated " + (r.updated || "unknown"));
      }
      plan.value = notes.join("\n");
      showLink?.();
    }
    purpose.addEventListener("change", update);
    update();
    panel.hidden = false;
  }
  // The full form can also be served independently, with its complete
  // instructions and no shell script. Enhance only the known hint fields.
  function setupFinancialGuidance() {
    const form = $("form#search[role=search]");
    if (!form) return;
    const source = $("select[name=source]", form);
    const scope = $("p.hint#scope", form);
    if (!source || !scope || scope.childElementCount || !$("input[name=term][aria-describedby=scope]", form)) return;
    const fallback = scope.textContent;
    const labor = !!$("option[value=union]", source) && !!$("option[value=payee]", source);
    // Leave any new or changed warnings alone. The older case template has
    // no dedicated ID on the optional paragraph.
    const extra = labor && all("p.hint:not([id])", form).find(node => !node.childElementCount &&
      node.textContent.trim() === "For labor filings, choose Union file number (such as 123-456) or Union payee. Match the capitalization of the reported payee name.");
    const messages = new Map([
      ["both", "Enter the start of a name to search Form 990 and campaigns. Roles filter campaigns only." +
        (labor ? " Search unions separately." : "")],
      ["irs", "Enter the start of a contractor or officer name, or a nonprofit’s nine-digit EIN."],
      ["cfor", "Enter the start of a name. Choose a role to narrow the results to payments, contributions or committee records."]
    ]);
    if (labor) {
      messages.set("union", "Enter a union file number, such as 123-456, to see annual reports.");
      messages.set("payee", "Enter the start of the reported payee name, matching its capitalization.");
    }
    const update = () => {
      const message = messages.get(source.value);
      if (extra) extra.hidden = !!message;
      scope.textContent = message || fallback;
    };
    scope.setAttribute("aria-live", "polite");
    source.addEventListener("change", update);
    window.addEventListener("pageshow", update);
    form.addEventListener("reset", () => setTimeout(update, 0));
    update();
  }
  function ready() {
    menu(false);
    setupFinancialGuidance();
    setupTools();
    setupTasks();
    setupFinder();
    setupLibrary();
    // The dashboard may have no fresh summary token. Fall back to the
    // normal form, preserving its POST and grant rechecks.
    const create = $(".rc-addcase #new-case");
    if (create && location.hash === "#new-case") {
      create.closest("details").open = true;
      create.focus();
    }
    setupReview();
    setupEvidenceFinder();
    setupChecksums();
    setupDistrictPlan();
    setupCaptureShortcut();
    directoryFilter()?.focus();
    const form = $("[data-quick-search]");
    if (form && $(".rc-frame[data-preview='0']")) {
      const related = form.closest("[data-related-search]");
      // A secondary lookup is dormant until the researcher opens it. Get
      // only a blank finance form. Never copy the module or its contents.
      if (related && !related.open) {
        const prepare = () => {
          if (!related.open) return;
          related.removeEventListener("toggle", prepare);
          hydrate(form);
        };
        related.addEventListener("toggle", prepare);
      } else hydrate(form);
    }
  }
  // Build a second, grouped print view from the result cells alone. Reading
  // only the text excludes receipts, case actions and edits to the input form.
  function filingBrief(brief, rows) {
    const fields = brief.dataset.briefFields.split(" ");
    if (!["ein", "tax_year", "filing_id"].every(key => fields.includes(key)) ||
        fields.some(key => !/^[a-z][a-z_]*$/.test(key)) || new Set(fields).size !== fields.length) return;
    const records = rows.map(row => all("td[data-field]", row).map(cell => cell.textContent));
    if (records.some(record => record.length !== fields.length)) return;
    const labels = {
      ein:"EIN", filing_id:"Filing ID", return_type:"Form",
      net_assets_eoy:"Net assets at year end", net_assets_boy:"Opening net assets",
      total_assets_boy:"Opening assets", total_liabilities_boy:"Opening liabilities",
      total_assets_eoy:"Closing assets", total_liabilities_eoy:"Closing liabilities",
      salaries_comp_emp_benefits:"Salaries, compensation and benefits",
      lobbying_pct_expenses:"Lobbying share of expenses", comp_from_org:"Organization pay",
      comp_from_related:"Related organizations", title_txt:"Title", counterparty_ein:"Counterparty EIN",
      first_officer_id:"First officer ID", first_grant_id:"First grant ID",
    };
    function add(parent, tag, text, style) {
      const node = document.createElement(tag);
      if (style) node.className = style;
      if (text) node.textContent = text;
      parent.append(node);
      return node;
    }
    function amount(text) {
      // Retain the reported precision, including values beyond Number.MAX_SAFE_INTEGER.
      return text.replace(/^(-?)(\d+)(\.\d+)?$/, (_, sign, whole, fraction) =>
        sign + "$" + whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",") + (fraction || ""));
    }
    const container = $("[data-brief-records]", brief);
    for (const record of records) {
      const values = Object.fromEntries(fields.map((key,i) => [key, record[i]]));
      const parent = add(container, "article");
      const used = new Set();
      const parties = values.direction === "received" ? {ein:"Recipient EIN", counterparty_ein:"Grantor EIN"} :
        values.direction === "paid" ? {ein:"Grantor EIN", counterparty_ein:"Recipient EIN"} : {};
      function take(key) {
        used.add(key);
        return values[key] || "—";
      }
      function group(keys, money=false, style="") {
        const names = keys.split(" ").filter(key => fields.includes(key) && !used.has(key));
        if (!names.length) return;
        const list = add(parent, "dl", "", style);
        for (const key of names) {
          const pair = add(list, "div");
          const label = parties[key] || labels[key] || key[0].toUpperCase() + key.slice(1).replaceAll("_"," ");
          add(pair, "dt", label);
          const text = take(key);
          const value = key === "lobbying_pct_expenses" && text !== "—" ? text + "%" : text;
          add(pair, "dd", money ? amount(value) : value).dir = "auto";
        }
      }
      const name = fields.includes("person_name") ? "person_name" :
        fields.includes("counterparty_name") ? "counterparty_name" : "org_name";
      const year = name === "counterparty_name" ? "Grantor tax year " : "Tax year ";
      const heading = add(parent, "h3", year + take("tax_year") + " · ");
      add(heading, "bdi", take(name));
      group("ein filing_id return_type state period_start period_end evidence_status", false, "mh-brief-source");
      group("direction position counterparty_ein grant_count first_grant_id title_txt source_rows first_officer_id");
      group("total_revenue total_expenses revenue_less_expenses net_assets_eoy net_assets total_amount total_reported_compensation", true, "mh-brief-main");
      if (values.criteria && values.source_lines) {
        const checks = values.criteria.split(" | ");
        const lines = values.source_lines.split(" | ");
        if (checks.length === lines.length) {
          const list = add(parent, "dl", "", "mh-brief-checks");
          checks.forEach((caption, i) => {
            const pair = add(list, "div");
            add(pair, "dt", caption);
            add(pair, "dd", lines[i]);
          });
          used.add("criteria");
          used.add("source_lines");
        }
      }
      group("criteria source_lines review_context", false, "mh-brief-checks");
      group("employees_count volunteers_count");
      group("contributions_and_grants government_grants membership_dues program_service_revenue investment_income other_revenue", true);
      group("grants_paid salaries_comp_emp_benefits professional_fundraising_fees total_fundraising_expenses other_expenses lobbying_expense lobbying_pct_expenses", true);
      group("total_assets_boy total_assets_eoy total_liabilities_boy total_liabilities_eoy net_assets_boy net_assets_change", true);
      group("comp_from_org comp_from_related other_compensation cash_amount noncash_amount", true);
      group(fields.join(" "));
    }
    $("[data-print-brief]", brief).addEventListener("click", () => window.print());
    brief.hidden = false;
  }
  for (const hint of all(".mh-scroll-hint")) {
    const table = $(".mh-table", hint.closest("section"));
    if (!table) continue;
    for (const cell of all("td[dir=auto]", table)) {
      if (cell.textContent.length > 60) cell.dataset.long = "";
    }
    const measure = () => { hint.hidden = table.scrollWidth <= table.clientWidth + 1; };
    measure();
    if ("ResizeObserver" in window) {
      const observer = new ResizeObserver(measure);
      observer.observe(table);
      observer.observe($("table", table));
    }
  }
  // Print the already displayed result. Keep edited inputs, case forms and
  // hidden receipts out of the print layout. Never repeat a provider lookup.
  for (const button of all("[data-print-report]")) {
    const section = button.closest("section");
    const table = $(".mh-table table", section);
    if (!table || !CSS.supports("selector(:has(*))")) continue;
    const labels = all("thead th", table).map(th => th.textContent.trim());
    const rows = all("tbody tr", table);
    if (!labels.length || rows.some(row => row.cells.length !== labels.length)) continue;
    rows.forEach(row => [...row.cells].forEach((cell, i) => {
      if (!cell.classList.contains("mh-actions")) cell.dataset.field = labels[i];
    }));
    section.classList.add("mh-printable");
    button.hidden = false;
    const brief = $("[data-brief-fields]", section);
    button.addEventListener("click", () => {
      if (brief) brief.open = false;
      window.print();
    });
    if (brief) filingBrief(brief, rows);
  }
  // The case writer and reader have independent form stores. Keep the saved
  // page intact and offer a new public lookup only beside a known source link.
  function caseReviews() {
    const base = "/research-console/pilot/";
    const candidates = [], campaign = [], legislature = [], education = [], captures = [];
    // A case and its review script may be served by different releases.
    // Match only the exact approved path on this host or its former port.
    function sourceLink(anchor, port, path) {
      const host = "https://" + location.hostname;
      const href = anchor.getAttribute("href");
      return href === host + path || href === host + ":" + port + path;
    }
    function periodYear(day) {
      if (!/^(19|20)\d\d-\d\d-\d\d$/.test(day)) return;
      const d = new Date(day);
      if (Number.isFinite(+d) && d.toISOString().startsWith(day)) return day.slice(0, 4);
    }
    function offer(article, tool, identifier, year, record, category = "") {
      const union = tool.startsWith("olms_");
      if (!/^(19|20)\d\d$/.test(year) || !Number(identifier)) return;
      if (union) {
        if (!/^\d{1,6}$/.test(identifier) || !/^[1-9]\d{0,9}$/.test(record || "")) return;
        if (tool === "olms_vendors_paid" && !/^50[12456]$/.test(category)) return;
      } else if (!/^\d{9}$/.test(identifier) || record === "Unreported" ||
                 !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(record || "")) return;
      const link = all(".rc-reports a, .ref-source a, .rx-tools > a", article)
        .find(a => sourceLink(a, 8446, "/irs990/query/" + tool));
      if (!link) return;
      candidates.push({article, tool, external: link.target === "_blank", fields: {identifier, year, record, category}});
      return true;
    }
    const history = "amended_transaction_chains", roles = "committee_statement_history";
    function campaignOffer(article, source, tool, fields) {
      const link = all(".rc-reports a, .ref-source a, .rx-tools > a", article)
        .find(a => sourceLink(a, 8447, "/cfor/query/" + source));
      if (!link) return;
      for (const [name, value] of Object.entries(fields)) {
        if (["effective", "start_date", "end_date"].includes(name)) {
          if (!periodYear(value)) return;
        } else if (name === "date_tolerance") {
          if (!/^([0-9]|[12][0-9]|30)$/.test(value)) return;
        } else if (!/^\d{1,32}$/.test(value) || !/[1-9]/.test(value)) return;
      }
      campaign.push({article, tool, external: link.target === "_blank", fields});
    }
    function statement(article, committee_id, stamp) {
      const effective = /^(\d{4}-\d\d-\d\d)(?:[ T]\d\d:\d\d(?::\d\d)?)?$/.exec(stamp)?.[1];
      campaignOffer(article, roles, roles, {committee_id, effective});
    }
    function campaignObservation(article, locator, version) {
      const item = /^(contributor_payee_search|transactions_search|amended_transaction_chains|committee_transfers) · Filer ID (\d+) · Transaction ID (\d+) · Original ID (\d+) · Source line \d+(?:-\d+)?(?: · Other committee ID (\d+))?$/.exec(locator);
      if (item) {
        const fields = {filer_id:item[2], transaction_id:item[3], original_id:item[4]};
        if (item[1] === "committee_transfers") {
          return campaignOffer(article, item[1], item[1], {...fields, other_id:item[5]});
        }
        if (!item[5]) return campaignOffer(article, item[1], history, fields);
      }
      const role = /^committee_statement_history · Committee ID (\d+) · Effective ([0-9 T:-]+)(?: · First source row \d+)?$/.exec(locator);
      if (role) return statement(article, role[1], role[2]);
      const filer = /^filer_summary · Filer ID (\d+)$/.exec(locator);
      if (filer) return campaignOffer(article, "filer_summary", "filer_summary", {filer_id:filer[1]});
      // A group or missing counterpart cannot be reduced to a single pair.
      const pair = /^committee_reconciliation · Sender ID (\d+) · Recipient ID (\d+) · Expenditure ID (\d+) · \d{4}-\d\d-\d\d · Contribution ID (\d+) · \d{4}-\d\d-\d\d$/.exec(locator);
      const range = /^Report observation · Dates (\S+) to (\S+) · Tolerance (\d+) days · Release /.exec(version);
      if (pair && range) campaignOffer(article, "committee_reconciliation", "committee_reconciliation",
        {sender:pair[1], recipient:pair[2], expenditure:pair[3], contribution:pair[4],
         start_date:range[1], end_date:range[2], date_tolerance:range[3]});
    }
    for (const article of all('article.hit[id^="citation-"]')) {
      const facts = new Map();
      for (const term of all(":scope > details.facts > dl > dt", article)) {
        const value = term.nextElementSibling;
        if (value?.tagName === "DD") facts.set(term.textContent, facts.has(term.textContent) ? null : value.textContent);
      }
      if (!facts.get("Saved")) continue;
      if ($(".byline .badge.irs", article)) {
        const year = /^Tax year (\d{4})(?: · |$)/.exec($(":scope > p.hint", article)?.textContent)?.[1];
        for (const key of ["ngo_contractors_out", "filings_by_eins"]) {
          if (offer(article, key, facts.get("Filer EIN"), year, facts.get("Filing ID"))) break;
        }
      } else if ($(".byline .badge.olms", article)) {
        const id = facts.get("F_NUM"), year = periodYear(facts.get("Period end"));
        const key = facts.has("Disbursement code") ? "olms_vendors_paid" : "olms_filing_compliance";
        offer(article, key, id, year, facts.get("Report ID"), facts.get("Disbursement code"));
      } else if ($(".byline .badge.cfor", article)) {
        if (facts.has("Committee ID")) statement(article, facts.get("Committee ID"), facts.get("Effective at"));
        else campaignOffer(article, history, history, {filer_id:facts.get("Filer ID"),
          transaction_id:facts.get("Effective transaction ID"), original_id:facts.get("Original ID")});
      }
    }
    function legislativeObservation(article, locator, version) {
      const link = all(":scope > .ref-source > a, :scope > .rx-tools > a", article)
        .find(a => sourceLink(a, 8451, "/legiview/documents"));
      if (!link) return;
      const item = /^(?:(documents|document_versions) · )?OLIS · (20\d\d[A-Z][A-Z0-9]{0,4}) ([HS](?:B|JR|CR|R|JM|M)[1-9]\d{0,5}) · ([A-Za-z][A-Za-z0-9]{0,64}) ([A-Za-z0-9_.-]{1,80}) · LegiView document ([1-9]\d{0,18})$/.exec(locator);
      if (!item) return;
      const [, origin, session, measure, entity, source, document_id] = item;
      if ((!origin && entity !== "CommitteePublicTestimony") ||
          (entity === "CommitteePublicTestimony" && !/^\d{1,20}$/.test(source))) return;
      const archive = /^Archive version ([1-9]\d{0,18}) \(ID ([1-9]\d{0,18})\)$/.exec(version);
      if (!archive && !["No archived file version recorded", "No current archive version selected"].includes(version)) return;
      const version_number = archive?.[1] || "", version_id = archive?.[2] || "";
      if ([document_id, version_id, version_number].some(id => id.length === 19 && id > "9223372036854775807")) return;
      // Only the full reference card carries the recorded file checksum.
      // The case report view can compare version identifiers alone.
      const hashes = all(":scope > details > summary + code", article);
      const digest = hashes[0]?.textContent || "";
      if (hashes.length && (hashes.length !== 1 || !archive || !/^[0-9a-f]{64}$/.test(digest))) return;
      const fields = {session, measure, entity, source, document_id, version_number, version_id, digest};
      legislature.push({article, tool:archive ? "document_versions" : "documents", external:link.target === "_blank", fields});
    }
    function educationObservation(article, locator, version, detail) {
      const link = all(":scope > .ref-source > a, :scope > .rx-tools > a", article)
        .find(a => sourceLink(a, 8450, "/edscanner/school-boards/meetings"));
      if (!link) return;
      const title = $(":scope > h4, :scope > h3", article)?.textContent;
      const hashes = all(":scope > details > summary + code", article);
      const digest = hashes[0]?.textContent || "";
      if (hashes.length && (hashes.length !== 1 || !/^[0-9a-f]{64}$/.test(digest))) return;
      // The original panel issued only a current meeting or an exact meeting
      // or file version. Integrated observations also name the issuing tool.
      const match = /^(?:([a-z_]+) · )?District (\d+)(.*)$/.exec(locator);
      if (!match) return;
      const [, origin, district_id, tail] = match;
      function add(tool, expected, fields) {
        if (title !== expected || (digest && !("digest" in fields))) return;
        if (origin !== tool && (origin || !["board_meetings", "meeting_versions", "document_versions"].includes(tool))) return;
        for (const [key, value] of Object.entries(fields)) {
          if (["digest", "state", "agency_id_nces"].includes(key)) continue;
          if (!/^[1-9]\d{0,18}$/.test(value) || (value.length === 19 && value > "9223372036854775807")) return;
        }
        education.push({article, tool, external:link.target === "_blank", fields});
      }
      if (!tail && version === "District directory") {
        // No fallback to a statewide search if the NCES ID is missing.
        const district = /^.+ · ([A-Z]{2})\. NCES ID (\d{7})\. Updated .+\.$/.exec(detail);
        if (district) add("districts", "School district " + district_id,
          {district_id, state:district[1], agency_id_nces:district[2]});
        return;
      }
      const agreement = /^ · Package (\d+) · Agreement document (\d+)$/.exec(tail);
      if (agreement && version === "Agreement archive record") {
        return add("labor_agreements", "Labor agreement document " + agreement[2],
          {district_id, package_id:agreement[1], document_id:agreement[2], digest});
      }
      const board = /^ · Board source (\d+)(?: · Meeting (\d+)(?: · (Agenda item|Document) (\d+))?)?$/.exec(tail);
      if (!board) return;
      const [, board_source_id, meeting_id, kind, child] = board;
      if (!meeting_id) {
        if (version === "Board source record") add("board_sources", "School board source " + board_source_id,
          {district_id, board_source_id});
        return;
      }
      const meeting = {district_id, board_source_id, meeting_id};
      const label = "School board meeting " + meeting_id + (kind ? " · " + kind + " " + child : "");
      if (kind === "Agenda item") {
        if (version === "Current agenda item") add("board_agenda", label, {...meeting, agenda_item_id:child});
        return;
      }
      const file = kind === "Document";
      const fields = file ? {...meeting, document_id:child, digest} : {...meeting, digest};
      if (version === (file ? "Current document record" : "Current meeting record")) {
        return add(file ? "board_documents" : "board_meetings", label, fields);
      }
      const archive = /^(File|Meeting) version (\d+) \(ID (\d+)\)$/.exec(version);
      if (archive && archive[1] === (file ? "File" : "Meeting")) {
        add(file ? "document_versions" : "meeting_versions", label,
          {...fields, version_number:archive[2], version_id:archive[3]});
      }
    }
    function captureObservation(article, locator, version) {
      // A platform ID is not the local row number. Only a complete, saved
      // reference can supply the capture time and record checksum.
      const link = all(":scope > .ref-source > a", article)
        .find(a => sourceLink(a, 8452, "/osint/resources"));
      const found = /^(X API|YouTube Data API) · ([A-Za-z0-9./: ]{1,60}) · (Post|Comment|Video) ([A-Za-z0-9_-]{1,63})$/.exec(locator);
      const time = /^Captured UTC (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00))$/.exec(version);
      const hashes = all(":scope > details > summary + code", article);
      if (!link || !found || !time || hashes.length !== 1 || !/^[a-f0-9]{64}$/.test(hashes[0].textContent)) return;
      const [, provider, api, kind, item] = found;
      const platform = provider === "X API" ? "X" : "YouTube";
      if ($(":scope > h4", article)?.textContent !== platform + " " + kind.toLowerCase() + " " + item) return;
      if (platform === "X" ? kind !== "Post" || !/^[1-9]\d{0,19}$/.test(item) ||
          !["GET /2/tweets/search/recent", "GET /2/tweets/search/all", "GET /2/users/:id/tweets"].includes(api)
        : kind === "Video" ? item.length !== 11 || !["youtube.data.v3.search", "youtube.data.v3.playlistItems"].includes(api)
        : kind !== "Comment" || item.length < 6 || api !== "youtube.data.v3.commentThreads") return;
      captures.push({article, tool:"captures", external:link.target === "_blank",
        fields:{provider, api, kind, item, captured:time[1], digest:hashes[0].textContent}});
    }
    function observation(article, locator, version, detail) {
      if (/^(X API|YouTube Data API) · /.test(locator)) return captureObservation(article, locator, version);
      if (/^(?:[a-z_]+ · )?District /.test(locator)) return educationObservation(article, locator, version, detail);
      if (locator.includes("OLIS · ")) return legislativeObservation(article, locator, version);
      if ($('a[href*="/cfor/query/"]', article)) return campaignObservation(article, locator, version);
      const tax = /^(filings_by_eins|ngo_contractors_out|ngo_related_orgs_sched_r) · Filer EIN (\d{9}) · Filing ID ([a-zA-Z0-9_.-]+)(?: · Listed EIN (?:\d{9}|Unreported))?$/.exec(locator);
      if (tax) {
        const year = /^Report observation · Tax year (\d{4})(?: · Period end \S+)? · Release /.exec(version)?.[1];
        return offer(article, tax[1], tax[2], year, tax[3]);
      }
      const vendor = /^olms_vendors_paid · Union file number (\d+) · Report ID (\d+) · Disbursement code (\d+)$/.exec(locator);
      if (vendor) {
        const day = /^Report observation · Period start \d{4}-\d\d-\d\d · Period end (\S+) · Release /.exec(version)?.[1];
        return offer(article, "olms_vendors_paid", vendor[1], periodYear(day), vendor[2], vendor[3]);
      }
      const filing = /^olms_filing_compliance · Union file number (\d+) · Latest report ID (\d+)$/.exec(locator);
      if (filing && /^Report observation · Data as of \S+ · Result kind OBSERVED · Release /.test(version)) {
        const days = [...detail.matchAll(/ · Period end (\S+) · /g)];
        if (days.length === 1) offer(article, "olms_filing_compliance", filing[1], periodYear(days[0][1]), filing[2]);
      }
    }
    for (const a of all('#case-references article[id^="reference-"]')) {
      const loc = $(":scope > h4 + p", a);
      if (loc) observation(a, loc.textContent, loc.nextElementSibling?.textContent,
        all(":scope > p.hint", a).at(-2)?.textContent || "");
    }
    for (const a of all(".rx-report .rx-entry")) {
      const p = $(":scope > p.hint", a);
      const school = /^((?:[a-z_]+ · )?District .+) · ([^·]+)$/.exec(p?.textContent);
      if (school) educationObservation(a, school[1], school[2], "");
      const legislative = /^(.+ · LegiView document \d+) · (.+)$/.exec(p?.textContent);
      if (legislative) legislativeObservation(a, legislative[1], legislative[2]);
      const parts = p?.textContent.split(" · Report observation · ");
      if (parts?.length === 2) observation(a, parts[0], "Report observation · " + parts[1], p.nextElementSibling?.textContent || "");
    }
    prepareReviews(base, "irs990", candidates);
    prepareReviews(base, "cfor", campaign);
    prepareReviews(base, "legiview", legislature);
    prepareReviews(base, "edscanner", education);
    prepareReviews(base, "osint", captures);
  }
  function prepareReviews(base, module, candidates) {
    if (!candidates.length) return;
    // GET carries no case or locator. The report service issues short-lived,
    // single-use, grant- and release-bound forms. No automatic search.
    const script = document.createElement("script");
    const sourceName = module === "irs990" ? "irs" : module;
    script.src = base + "static/" + sourceName + "-review.js";
    script.onerror = () => script.remove();
    script.onload = () => {
      script.remove();
      let tickets;
      try { tickets = JSON.parse(script.dataset.forms); } catch { return; }
      const controls = [];
      function finish(tool, message) {
        for (const control of controls) {
          if (control.tool === tool && !control.button.disabled) {
            control.button.disabled = true;
            control.note.textContent = message;
          }
        }
      }
      for (const {article, tool, external, fields} of candidates) {
        const ticket = tickets?.[tool];
        if (!/^[\w-]{43}$/.test(ticket)) continue;
        const form = document.createElement("form");
        form.className = "rc-" + sourceName + "-review";
        form.method = "post";
        form.action = base + "module/" + module + "/" + tool;
        if (external) { form.target = "_blank"; form.rel = "noopener"; }
        for (const [name, value] of Object.entries({action: "revisit_filters", ticket, ...fields})) {
          const input = document.createElement("input");
          input.type = "hidden"; input.name = name; input.value = value;
          form.append(input);
        }
        const button = document.createElement("button"), note = document.createElement("small");
        button.textContent = "Review in Console";
        const scope = module === "osint" ? "a private comparison using the saved item, capture time and record checksum" :
          module === "edscanner" ? "Education filters using public IDs" +
          (fields.digest ? " and the recorded SHA-256" : " only") :
          module === "legiview" ? "legislative filters using public IDs" +
          (fields.digest ? " and the recorded SHA-256" : " only") :
          module === "cfor" ? (tool === "amended_transaction_chains" ?
          "amendment history using public IDs" : "campaign filters using public IDs and any report dates or tolerance") :
          "filters using public IDs, year" + (fields.category ? " and disbursement code" : "");
        note.textContent = "Prepare " + scope + (external ? " in a new tab" : "") + ". Review before running.";
        controls.push({tool, button, note});
        form.addEventListener("submit", () => finish(tool, "Reopen the case to prepare another review with this report."));
        form.append(button, note);
        const source = $(":scope > .rc-reports, :scope > .ref-source, :scope > .rx-tools", article);
        source.after(form);
      }
      setTimeout(() => {
        for (const tool of Object.keys(tickets)) finish(tool, "Review expired. Reopen the case to refresh.");
      }, 300000);
    };
    document.head.append(script);
  }
  if (location.protocol === "https:" && location.pathname === "/research-console/finance") caseReviews();

  if (document.documentElement.hasAttribute("data-prototype")) {
    window.previewWorkspace = {shelves, ready};
  } else {
    ready();
    window.addEventListener("pageshow", event => { if (event.persisted) location.reload(); });
  }
})();

// Compare only metadata in the adjacent, owner-authorized preview.
(() => {
  "use strict";
  const panel = document.querySelector("[data-capture-compare]");
  const table = panel?.nextElementSibling;
  if (!table?.matches(".mh-table")) return;
  const columns = ["Item ID", "Platform", "Kind", "Platform item ID", "Handle", "Display name",
    "Account ID", "Source timestamp (UTC)", "Captured (UTC)", "Provider", "API", "Recorded SHA-256"];
  const headings = [...table.querySelectorAll("thead th")].slice(-columns.length);
  if (!columns.every((name, i) => headings[i]?.textContent === name)) return;
  const rows = [...table.querySelectorAll("tbody tr")].map(row =>
    [...row.querySelectorAll("td[dir=auto]")].map(cell => cell.textContent));
  if (rows.length < 2 || rows.length > 25 || rows.some(row => row.length !== columns.length)) return;
  const choose = [panel.querySelector("[data-capture-first]"), panel.querySelector("[data-capture-second]")];
  const status = panel.querySelector("[data-capture-summary]");
  const fields = panel.querySelector("[data-capture-fields]");
  const known = value => value && value !== "Unknown";
  // The source reader validates UTC dates. Keep all six fractional digits.
  function instant(value) {
    const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,6}))?(?:Z|\+00:00)$/.exec(value);
    return match ? match[1] + (match[2] || "").padEnd(6, "0") : "";
  }
  function node(tag, text) {
    const element = document.createElement(tag);
    element.textContent = text;
    return element;
  }
  function compare() {
    fields.replaceChildren();
    fields.hidden = true;
    const [first, second] = choose.map(select => select.selectedIndex);
    if (first === second || !rows[first] || !rows[second]) {
      status.textContent = "Choose two different rows.";
      return;
    }
    const [a, b] = [rows[first], rows[second]];
    const samePlatform = a[1] === b[1];
    const sameItem = samePlatform && a[2] === b[2] && a[3] === b[3];
    const scope = !samePlatform ? "Different platforms" : sameItem ? "Same platform item" : "Different platform items";
    const sameOrigin = a[9] === b[9] && a[10] === b[10];
    const origin = sameOrigin ? "Same provider and API" : "Different provider or API";
    function relation(index) {
      if (!known(a[index]) || !known(b[index])) return "Missing information";
      return a[index] === b[index] ? "Same value" : "Different values";
    }
    function order(index) {
      const left = instant(a[index]), right = instant(b[index]);
      if (!left || !right) return "Time unavailable";
      if (left === right) return "Same instant";
      return "Row " + ((left < right ? first : second) + 1) + " earlier";
    }
    const archive = row => row[1] === "Web archive";
    const archives = [a, b].filter(archive).length;
    const timeLabel = ["Capture time", "Capture or job completion", "Job completion"][archives];
    status.textContent = [scope, origin, timeLabel + " · " + order(8)].join(" · ");
    function pair(label, note, render, tag = "bdi") {
      const group = document.createElement("div");
      const title = document.createElement("dt");
      title.append(node("strong", label), " · " + note);
      group.append(title);
      for (const index of [first, second]) {
        const value = document.createElement("dd");
        value.append(node("small", "Row " + (index + 1)), node(tag, render(rows[index])));
        group.append(value);
      }
      fields.append(group);
    }
    pair("Platform item", scope, row => row[1] + " " + row[2] + " " + row[3]);
    pair("Provider and API", origin, row => row[9] + " · " + row[10]);
    pair("Account IDs", samePlatform ? relation(6) : "Compare within one platform only", row => row[6]);
    pair("Handle and display name", "Labels only", row => row[4] + " · " + row[5]);
    pair(columns[7], order(7), row => row[7]);
    pair(columns[8], order(8), row => archive(row) ? "Job completed · " + row[8] : row[8]);
    const hashNote = archives === 1 ? "File and record checksums cannot be compared"
      : archives === 2 ? "Whole WACZ files · " + relation(11)
      : sameItem && sameOrigin ? relation(11) : "Different items or sources";
    pair(columns[11], hashNote, row => row[11], "code");
    pair("Local item ID", "Use in Capture details", row => row[0]);
    fields.hidden = false;
  }
  choose.forEach((select, side) => {
    rows.forEach((row, i) => {
      const label = "Row " + (i + 1) + " · " + row[1] + " " + row[2] + " " + row[3] + " · " + row[8];
      select.add(new Option(label, String(i + 1)));
    });
    select.selectedIndex = side;
    select.addEventListener("change", compare);
  });
  panel.hidden = false;
  panel.addEventListener("toggle", () => {
    if (panel.open && !panel.hidden) compare();
    else {
      fields.replaceChildren();
      status.textContent = "";
    }
  });
  window.addEventListener("pagehide", () => {
    panel.hidden = true;
    panel.open = false;
    for (const select of choose) select.replaceChildren();
    fields.replaceChildren();
    rows.length = 0;
    status.textContent = "";
  }, {once:true});
})();

// Suggested limits follow the seven reviewed source forms. A local plan
// never supplies form parameters, selects an account or starts a collection.
(() => {
  "use strict";
  const panel = document.querySelector("[data-collections] [data-capture-plan]");
  if (!panel) return;
  const methods = new Map([
    ["Recent posts", ["X", "Query terms", "Max results", 10, 5000,
      "Use Date min and Date max within the provider’s recent search window. Check reply and repost filters. Try Dry run only first."]],
    ["Conversation replies", ["X", "Conversation or post ID", "Max results per conversation", 10, 5000,
      "Confirm the root conversation ID and optional terms. This uses recent search and may miss older replies."]],
    ["Full archive search", ["X", "Query terms", "Max results", 10, 5000,
      "Confirm access to full archive search. Set start and end times in UTC and try Dry run only before using read credits."]],
    ["Account timeline", ["X", "User ID or username", "Max results per account", 10, 5000,
      "Confirm the user ID behind the handle. Username lookup can require an extra request. Set the start and end times in UTC."]],
    ["Video search", ["YouTube", "Keyword terms", "Max results per term", 1, 500,
      "Review the date range and optional channel ID. A keyword search may omit relevant videos."]],
    ["Channel scan", ["YouTube", "Channel ID or handle", "Max videos", 1, 5000,
      "Confirm the channel and upload dates. Leave comment scanning off unless you budget separately for comments on each video."]],
    ["Video comments", ["YouTube", "Video ID", "Max comments per video", 1, 1000,
      "Verify the video ID. This collects public top-level comments. Disabled, deleted or held comments can leave gaps."]]
  ]);
  const field = name => panel.querySelector("[data-plan-" + name + "]");
  const method = field("method"), target = field("target"), limit = field("limit");
  const date = field("date"), budget = field("budget"), output = field("output");
  const status = field("status"), result = field("result");
  if (!method.options.length || [...method.options].some(option => !methods.has(option.value))) return;
  let revision = 0;
  function invalidate() {
    revision++;
    result.hidden = true;
    output.value = "";
    status.textContent = "";
  }
  function reset() {
    invalidate();
    for (const input of [target, limit, date, budget]) input.value = "";
    const [source, label, unit, min, max, guidance] = methods.get(method.value);
    field("label").textContent = source + " · " + label;
    field("unit").textContent = unit + " (" + min + "–" + max + ")";
    limit.min = String(min);
    limit.max = String(max);
    field("guidance").textContent = guidance;
  }
  function invalid(input, message) {
    status.textContent = message;
    input.focus();
  }
  method.addEventListener("change", reset);
  for (const input of [target, limit, date, budget]) input.addEventListener("input", invalidate);
  field("build").addEventListener("click", () => {
    invalidate();
    const [source, label, unit, min, max, guidance] = methods.get(method.value);
    const subject = target.value.trim(), cap = budget.value.trim();
    const unsafe = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
    if (!subject || subject.length > 240 || unsafe.test(subject))
      return invalid(target, "Enter one public target on a single line.");
    if (method.value === "Conversation replies" && !/^[1-9][0-9]{0,19}$/.test(subject))
      return invalid(target, "Enter a numeric conversation or post ID.");
    if (method.value === "Video comments" && !/^[A-Za-z0-9_-]{11}$/.test(subject))
      return invalid(target, "Enter the 11-character video ID.");
    if (!/^[1-9][0-9]*$/.test(limit.value) || !limit.validity.valid)
      return invalid(limit, "Enter a whole number from " + min + " to " + max + ".");
    if (!date.validity.valid) return invalid(date, "Check the review date.");
    if (cap.length > 80 || unsafe.test(cap))
      return invalid(budget, "Use one short line for the spending or quota limit.");
    output.value = [
      source + " · " + method.value + " · Draft only",
      label + " · " + subject,
      unit + " · " + limit.value,
      "Review date · " + (date.value || "To be decided"),
      "Spending or quota limit · " + (cap || "Unconfirmed. Check before running."),
      "1. " + guidance,
      "2. Open the matching blank form in your protected workspace. Confirm scope, provider access and cost. The result limit cannot cap charges.",
      "3. Record the platform item ID, source time and capture time. Keep the retained record checksum separate from any archive checksum."
    ].join("\n");
    result.hidden = false;
    status.textContent = "Plan ready on this page. No request was sent.";
  });
  field("copy").addEventListener("click", async () => {
    if (result.hidden || !output.value) return;
    const current = ++revision;
    try {
      await navigator.clipboard.writeText(output.value);
      if (current === revision) status.textContent = "Plan copied.";
    } catch {
      if (current !== revision) return;
      output.focus();
      output.select();
      status.textContent = "Copy the selected plan with Ctrl+C or Command+C.";
    }
  });
  field("clear").addEventListener("click", () => {
    reset();
    status.textContent = "Plan cleared from this page.";
    target.focus();
  });
  window.addEventListener("pagehide", reset);
  reset();
  panel.hidden = false;
})();
