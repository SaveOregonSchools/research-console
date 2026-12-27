"use strict";
// WSGI and the synthetic cookie jars stay in the Python harness.
const assert = require("node:assert/strict");
const path = require("node:path");
const readline = require("node:readline");
const {chromium} = require(require.resolve("playwright", {paths: [path.dirname(process.execPath), __dirname]}));
const input = readline.createInterface({input: process.stdin});
const pending = [];
const ready = new Promise(resolve => pending.push(resolve));
input.on("line", line => pending.shift()(JSON.parse(line)));
input.on("close", () => { while (pending.length) pending.shift()(null); });
function send(payload) {
  return new Promise(resolve => {
    pending.push(resolve);
    process.stdout.write(JSON.stringify(payload) + "\n");
  });
}

async function layout(page, label) {
  for (const width of [320,390,768,1024,1440]) {
    await page.setViewportSize({width,height:855});
    const issues = await page.evaluate(() => {
      const items = [...document.querySelectorAll("a,summary,button,select,input,table,.card,.badge,.module-name")];
      return items.filter(item => {
        if (!item.offsetWidth || item.type === "hidden" || item.classList.contains("rc-skip")) return false;
        const rect = item.getBoundingClientRect();
        return rect.left < -1 || rect.right > innerWidth + 1 ||
          (item.matches("button,.card,.module-name,table") && item.scrollWidth > item.clientWidth + 1);
      }).map(n => n.localName + "." + n.className);
    });
    assert.deepEqual(issues,[],label + " at " + width);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), label + " overflow");
  }
  await page.setViewportSize({width:375,height:820});
}

async function exercise(page, model) {
  const home = model.origin + "/usermgr/";
  async function openLink(control) {
    await control.focus();
    const [response] = await Promise.all([
      page.waitForNavigation({waitUntil:"load"}), control.press("Enter")
    ]);
    assert.equal(response.status(),200);
  }
  async function toggle(control) {
    await control.focus();
    await control.press("Enter");
    assert.ok(await control.evaluate(n => n.parentNode.open));
  }
  const nav = name => page.locator("aside").getByRole("link",{name, exact:true});
  const button = name => page.getByRole("button",{name, exact:true});
  const registration = page.locator('[data-registration="fresh-index"]');
  await page.goto(home + "login");
  assert.match(await page.title(), /Research Console/);
  assert.equal(await page.locator("[name=csrf]").count(),1);
  await layout(page, "sign-in");
  await send({role:"operator"});
  await page.goto(home);
  await openLink(nav("Administration center"));
  assert.equal(page.url(),home + "administration");
  assert.equal(await page.locator(".admin-metrics dd").count(),4);
  await layout(page, "administration center");
  await openLink(page.getByRole("link",{name:"Open registry"}));
  await toggle(page.locator(".register > summary"));
  await toggle(page.locator(".guide summary"));
  assert.match(await page.locator(".guide").innerText(),/SIST2/);
  const route = page.locator(".route").filter({hasText:"/fresh-index/"});
  await toggle(route.locator(":scope > summary"));
  await toggle(route.getByText("Add manually",{exact:true}));
  const form = route.locator('form:has(input[value="manual"])');
  await form.locator("[name=app_id]").fill("fresh-index");
  await form.locator("[name=name]").fill("Example records archive");
  assert.equal(await form.locator("[name=path]").inputValue(),"/fresh-index/");
  await layout(page, "registration options");
  await openLink(button("Add for approval"));
  assert.match(await registration.innerText(),/Pending/);
  await toggle(registration.locator("summary"));
  await openLink(button("Approve"));
  assert.match(await registration.innerText(),/Active/);
  await openLink(nav("Users and access"));
  await layout(page, "accounts and 2FA");
  await page.getByRole("searchbox").fill("reader");
  await openLink(button("Search"));
  assert.equal(await page.locator("tbody tr").count(),1);
  await openLink(page.getByRole("link",{name:"Edit reader"}));
  assert.equal(page.url(),model.origin + model.reader);
  const box = id => page.locator('[name="grant"][value="' + id + '"]');
  assert.ok(await box("irs990").isChecked());
  assert.ok(!await box("filestore").isChecked());
  assert.ok(await box("legiview-search").isChecked());
  await box("filestore").press("Space");
  assert.ok(await box("legiview-search").isChecked());
  await box("fresh-index").press("Space");
  await page.locator("[name=role_fresh-index]").selectOption("Admin");
  await layout(page, "separate grants");
  await openLink(button("Save access"));
  await openLink(nav("Activity history"));
  assert.match(await page.locator("main").innerText(), /Granted Admin/);
  await layout(page, "activity");
  await openLink(nav("Module registry"));
  await toggle(registration.locator("summary"));
  await openLink(button("Disable"));
  assert.match(await registration.innerText(),/Disabled/);
  await send({role:"reader"});
  await page.goto(home);
  const link = id => page.locator('main a[href="/usermgr/launch/' + id + '"]');
  assert.equal(await link("fresh-index").count(),0);
  assert.equal(await link("legiview-search").count(),1);
  assert.equal(await link("filestore").count(),1);
  assert.equal(await link("irs990").count(),0);
  await send({role:"operator"});
  await page.goto(home + "apps");
  await toggle(registration.locator("summary"));
  await openLink(button("Restore access"));
  await send({role:"reader"});
  await page.goto(home);
  assert.match(await link("fresh-index").innerText(),/Admin access/);
  assert.equal(await nav("Administration center").count(),0);
  await layout(page,"assigned services");
  await openLink(nav("Manage 2FA"));
  assert.equal(page.url(),home + "account#two-factor");
  assert.ok(await button("Set up two-step verification").isVisible());
  await layout(page,"self-service account controls");
  assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length),0);
}

async function main() {
  const model = await ready;
  const browser = await chromium.launch({executablePath:process.argv[2],headless:true,args:[
    "--disable-background-networking","--disable-component-update","--disable-extensions",
    "--disable-sync","--no-first-run","--host-resolver-rules=MAP * ~NOTFOUND"
  ]});
  try {
    const context = await browser.newContext({offline:true,serviceWorkers:"block"});
    context.setDefaultTimeout(7000);
    const page = await context.newPage();
    const errors = [];
    page.on("pageerror",error => errors.push(error.name));
    await context.route("**/*",async route => {
      const req = route.request();
      assert.ok(req.url().startsWith(model.origin + "/usermgr/"));
      const headers = await req.allHeaders();
      assert.ok(!headers.authorization && !headers.cookie);
      if (req.method() === "POST") {
        assert.equal(headers.origin,model.origin);
        assert.equal(headers["content-type"],"application/x-www-form-urlencoded");
        assert.equal(new URLSearchParams(req.postData()).getAll("csrf").length,1);
      }
      const reply = await send({url:req.url(),method:req.method(),origin:headers.origin,data:req.postData() || ""});
      if (!reply) return route.abort();
      return route.fulfill(reply);
    });
    await exercise(page,model);
    assert.deepEqual(errors,[]);
    assert.equal(pending.length,0);
    console.error("PASS offline Chromium",browser.version(),"administration, registration lifecycle, grants, activity, 2FA, keyboard, 320–1440px");
  } finally {
    await browser.close();
  }
}
main().then(() => process.stdout.write(JSON.stringify({complete:true}) + "\n"))
  .catch(error => { console.error(error); process.exitCode=1; })
  .finally(() => { input.close(); process.stdin.pause(); });
